# Hysteria 2

Current native implementation review, regression coverage, CPU/RSS snapshots and component benchmarks: [2026-10-18 measurements](benchmarks/native-hy2-masque-2026-10-18.md).

The Go backend supports Hysteria 2 TCP and UDP clients/servers, authenticated with one nonempty shared `auth` string. It implements HY2 framing, HTTP/3 authentication, TCP/UDP sessions, Salamander and hopping inside yuhaiin. BBR/Brutal are MIT-licensed controllers adapted from Hysteria; QUIC remains `github.com/apernet/quic-go`.

## Server configuration

Save this inbound through the existing `inbound.put` RPC. Hysteria owns QUIC and HTTP/3, so select the existing `tcp_udp` network in `udp_only` mode. Its `tls` or `tls_auto` transport configures the QUIC handshake rather than wrapping a TCP listener.

```json
{
  "id": "hy2-server",
  "name": "Hysteria 2",
  "enabled": true,
  "network": {
    "type": "tcp_udp",
    "tcp_udp": { "host": "0.0.0.0:443", "udp": "udp_only" }
  },
  "transports": [
    {
      "type": "tls_auto",
      "tls_auto": { "serverNames": ["hy2.example.com"] }
    }
  ],
  "protocol": {
    "type": "hysteria2",
    "hysteria2": {
      "auth": "replace-with-your-password",
      "uploadBps": 0,
      "downloadBps": 0,
      "ignoreClientBandwidth": false,
      "disableUdp": false
    }
  }
}
```

`tls_auto` creates and persists one ECDSA CA in the existing inbound store when `caCertBase64` and `caKeyBase64` are empty; a CA that you provide or saved before is kept. Obtain its public `caCertBase64` through `inbound.get` and decode it to a CA PEM file for clients. Treat `caKeyBase64` as private key material. Restarting the server keeps its CA; leaf certificates are regenerated as needed. Configure a matching, nonempty SNI. TLS-auto provides a compatible ECDSA leaf certificate for QUIC and HTTP/3.

A static `tls` transport with the existing `certificates` / `serverNameCertificate` fields is also supported. Other TCP transports and the existing custom `quic` network cannot wrap Hysteria.

## Client configuration

Save a node through `node.put` (or `nodes.post`), using the usual tagged chain representation:

```json
{
  "id": "hy2-client",
  "name": "Hysteria 2",
  "group": "default",
  "origin": "manual",
  "enabled": true,
  "chain": [
    {
      "type": "hysteria2",
      "hysteria2": {
        "host": "server.example.com:443",
        "auth": "replace-with-your-password",
        "tls": {
          "servernames": ["hy2.example.com"],
          "ca_cert": "BASE64_OF_CA_PEM",
          "insecure_skip_verify": false
        },
        "upload_bps": 0,
        "download_bps": 0
      }
    }
  ]
}
```

`ca_cert` is one base64-encoded PEM bundle. It can hold several certificates, for example the old and the new CA during a rotation. A list of PEM blobs, as earlier versions saved it, is still read and joined into one bundle. With a publicly trusted server certificate, omit it. Certificate verification is enabled by default. `insecure_skip_verify` remains an explicit option. TLS is mandatory; ALPN is managed by Hysteria. The endpoint defaults to port 443; absent explicit SNI, its hostname is used.

The client obtains its UDP transport from the preceding chain proxy. It opens one shared QUIC connection lazily, respects caller cancellation during setup, and reconnects for new requests after disconnection. Existing streams/UDP sessions fail on disconnection and are not replayed. Closing a client permanently closes it.

## Happy Eyeballs / first available address

For an ordinary single-port hostname without `hop_addresses`, the client
uses **Happy Eyeballs v2 (RFC 8305)** rather than choosing one DNS answer at
random. A and AAAA lookups start concurrently. When a response arrives first
from the nonpreferred address family, the client waits up to 50 ms for the
preferred family before connecting; it does not wait for a stalled DNS answer.
Addresses from both families are interleaved (respecting the resolver's family
preference), connection attempts are staggered by 250 ms, and a failed attempt
allows the next address to start immediately. No more than three QUIC
handshakes run at once. The first authenticated connection wins. Failed or
late successful attempts close their sockets, transports, and QUIC sessions.
The last successful endpoint is preferred when a new session is necessary; the
client waits up to the same 50 ms for its DNS answer before trying another one.
Concurrent requests share one session setup, and it continues when the request
that started it is canceled.
Existing streams are not replayed after a disconnected QUIC session.

To use a **list of addresses as failover candidates rather than periodic
hopping**, enable `happy_eyeballs` explicitly:

```json
{
  "host": "relay-a.example.com:443",
  "hop_addresses": ["relay-b.example.com:443", "[2001:db8::1]:443"],
  "happy_eyeballs": true,
  "tls": { "servernames": ["hy2.example.com"] }
}
```

The `host` entry is included in the race and each hostname contributes all
its resolved IP addresses. A failed DNS lookup for one candidate does not
prevent other valid candidates from being used. When a port list/range is
configured, one port per resolved IP is sampled for each race, to avoid launching
thousands of simultaneous handshakes. The last successful endpoint is tried
first in addition to that sample, so a port that has since been blocked does not
prevent others in the range from being used. To fail over
between distinct port numbers on one IP, configure separate entries with
single ports. Unlike periodic hopping, a winning path stays fixed until its
QUIC session disconnects. All targets must speak compatible Hysteria 2 and
pass the configured authentication and TLS checks. They may be different
Hysteria servers because each candidate starts an independent QUIC session.

With `happy_eyeballs` omitted/false, existing `hop_addresses` continue
using their original periodic address-hopping behavior. Port-range hopping
without a relay list also keeps its original behavior. The `happy_eyeballs`
option and the original hopping behavior are intentionally separate.

## Port hopping

The client accepts the [official list/range syntax](https://v2.hysteria.network/docs/advanced/Port-Hopping/) in `host`, for example
`server.example.com:443,20000-20020` or `[2001:db8::1]:20000-20020`. It changes
both the destination port and local UDP socket while retaining the same QUIC
connection, TCP streams and UDP sessions. This is periodic hopping, not parallel
transmission over multiple paths. Scoped IPv6 addresses are unsupported for hopping,
but can be used as `happy_eyeballs` candidates.

Client intervals are in seconds:

```json
{ "host": "server.example.com:20000-20020", "hop_interval_seconds": 30 }
```

Alternatively set `min_hop_interval_seconds` and `max_hop_interval_seconds` for a
random interval. Fixed and random settings are mutually exclusive; the minimum
is 5 seconds. All three zero/omitted means 30 seconds. A single port retains the
existing non-hopping transport. DNS, SNI and the preceding chain proxy use the
existing mechanisms; subsequent hop sockets use the client's lifetime context.

On the server, keep a single UDP listen address (for example `0.0.0.0:443`) and
set the protocol's optional `hopPorts` to `20000-20020` or `443,20000-20020`.
On Linux this installs native nftables rules forwarding those UDP ports to the
listener. Rules cover external arrivals and local clients, are scoped to the
bound address (or local destinations for a wildcard listener), and are removed
when the inbound stops. A stable per-listener table replaces stale rules after a
restart on the same bound address. No additional UDP listeners or userspace forwarding process is needed.

Automatic server rules require kernel nftables/NAT support and root or
`CAP_NET_ADMIN` in the listener's network namespace. In Podman, use
`--cap-add NET_ADMIN`; ports must also be published or reachable through its
network. Permit **every hop UDP port** in host firewalls and cloud security
groups. Choose ranges that do not overlap other services or inbounds. An explicit
`hopPorts` setting fails if rules cannot be installed; it does not silently fall
back. On other operating systems, leave `hopPorts` empty and manage UDP
forwarding externally. Empty `hopPorts` also allows existing external forwarding
on Linux. Server bandwidth, TLS-auto and Salamander work unchanged with hopping.

The frontend exposes the port list/range and interval controls. An isolated
Linux integration test keeps TCP and UDP sessions active through two hops over
IPv4 and IPv6/Salamander and checks socket/rule cleanup. For an external-client
container test and throughput comparison, run:

```sh
python scripts/bench/hysteria2/run_hopping.py \
  --official /absolute/path/to/hysteria-linux-amd64 \
  --image docker.io/library/debian:trixie-slim \
  --output /tmp/hysteria2-hopping.json
```

This creates and removes its own Podman network and containers. Only the server
container receives `NET_ADMIN`; host firewall rules are not changed. The image
needs a shell and glibc for the native SQLite fixture.

## Address hopping through UDP relays

To switch between multiple UDP relays to the **same Hysteria 2 server and UDP
listener**, add `hop_addresses` to the client configuration. `host` is included
as the first relay; additional entries accept the same single-port, list and
range syntax as `host`:

```json
{
  "host": "relay-a.example.com:20000-20020",
  "hop_addresses": [
    "relay-b.example.com:30000-30020",
    "[2001:db8::1]:443"
  ],
  "hop_interval_seconds": 30,
  "tls": { "servernames": ["hy2.example.com"] }
}
```

Keep the normal `auth` and CA certificate settings. The TLS server name is
fixed for the entire connection: explicitly set it to the final server's
certificate name when the relay hostname differs. If omitted, it continues to
default to the hostname in `host`.

With `hop_addresses` set, every A/AAAA address returned by the configured
resolver for `host` and each additional hostname enters the hop pool. For
example, `"host": "relays.example.com:443"` together with
`"hop_addresses": ["relays.example.com:443"]` enables hopping across all of
that domain's returned IPs. Each hostname is resolved once per session; DNS is
refreshed when a new session is established, not on every hop or by TTL. The
existing resolver's address-family options are respected. All configured
hostnames must resolve successfully. Entries resolving to the same IP have their
port sets merged. Initially an IP and one of its ports are chosen randomly. On each
hop, a different IP is chosen when available, then one of that IP's ports.
Selection gives each resolved IP equal weight regardless of its port count.
Fixed/random interval settings and defaults are shared with port hopping.
Scoped IPv6 addresses are unsupported.
Omitting or clearing `hop_addresses` retains the existing single-IP selection
for ordinary hostnames and port hopping, even when DNS returns multiple IPs.

The transport opens a new socket for the selected relay, including the correct
address family and preceding chain proxy destination. It temporarily keeps the
previous socket receiving replies. The QUIC connection, TCP streams and UDP
sessions remain the same. The server requires no additional address-hopping
configuration; every relay must forward UDP without terminating QUIC, and NAT
or forwarding must provide a working return path through that relay. Independent
Hysteria servers cannot share an existing connection simply by using the same
password and certificate.

The client transport uses portable Go UDP sockets and explicitly opens `udp4`
or `udp6` for the selected relay. IPv4 and IPv6 entries can therefore share one
hop pool, including on macOS, provided both families are reachable. Linux
nftables support is only needed for the server's optional automatic port-range
rules, not for client-side address hopping. macOS amd64/arm64 builds are checked;
mixed-family runtime tests currently run on Linux, not on a real Mac.

This is periodic switching, not health-based failover or simultaneous multipath.
A local socket-open failure skips that hop. An unreachable relay is not detected
before switching: traffic may stall until the next hop, and an extended outage
can exceed QUIC's idle timeout and close existing sessions. Relays with different
latency, bandwidth or MTU can cause pauses or retransmissions during a switch.
Like the existing port-hopping transport, this uses QUIC's generic PacketConn
path without client GSO/OOB optimizations. WAN throughput has not been benchmarked.

`TestAddressHoppingKeepsTCPAndUDPSessions` exercises two timed hops through
distinct relay IPs with persistent TCP/UDP sessions, direct and preceding-proxy
transports, Salamander, mixed IPv4/IPv6 relay addresses, and socket cleanup.
These userspace UDP relays require no root privileges or firewall changes.

## Bandwidth and obfuscation

All bandwidth values use **bytes per second**, from each endpoint's perspective. `uploadBps` / `upload_bps` configure bytes sent; `downloadBps` / `download_bps` configure bytes received. Thus server upload is client download. Zero uses BBR; positive bandwidth follows HY2 negotiation and Brutal. Nonzero values must be at least 65536. For example, 200 Mbps is 25000000 bytes/second. Server `ignoreClientBandwidth` requests automatic congestion control instead of honoring the client's bandwidth declaration.

Set server `salamanderPassword` and client `salamander_password` to the same separate password to enable Salamander. The password must contain at least four bytes. Leaving the field empty disables obfuscation. Mixed configurations do not interoperate.

The server supplies the real peer/local addresses to the existing stream handler and a unique NAT migration ID for every UDP session. Destination changes within a UDP session are preserved. The embedding handler owns sniffing, routing, DNS hijacking, accounting and relay. TCP requests are accepted before that handler dials the destination; a subsequent target dial failure closes the stream. Unauthenticated HTTP/3 requests receive a 404 response.

Gecko, configurable webpage/reverse-proxy masquerade and share URL import/export are deferred. Related source comments identify those boundaries.

## Frontend configuration

[Companion frontend PR #453](https://github.com/yuhaiin/yuhaiin-react/pull/453) adds structured Hysteria 2 node and inbound editors. In the inbound Protocol section, select `hysteria2` and choose **Use**. The editor keeps the listen address, selects UDP-only and retains one existing TLS certificate configuration, or supplies `tls_auto` by default. Enter the shared password and the Server Names that clients will use as SNI, then save. Copy the generated public CA Cert into the client node's CA Certificate list; keep verification enabled and configure the same SNI.

The client and server editors expose bandwidth in bytes/s and optional Salamander passwords. Server controls also include ignoring client bandwidth and disabling UDP proxying. TLS-auto CA/auth fields survive saves and reselection. Hysteria manages ALPN, so its editors hide the TLS-enable and ALPN controls.

Merge the frontend companion before releasing the backend. Its existing workflow publishes the frontend bundle to `yuhaiin/yuhaiin.github.io`; the Go build workflow resolves and embeds that published revision. For local validation, run the backend with `-eweb /absolute/path/to/yuhaiin-react/dist` after building the frontend. The two PRs were tested together this way against a real SQLite store and TCP/UDP forwarding.

## Native implementation and validation

The HY2 wire format lives in `pkg/net/proxy/hysteria2/internal/wire`. The
native HTTP/3 Client/Server own authentication, TCP and UDP sessions, stream
cancellation, and connection shutdown. Salamander and port hopping no longer
depend on Hysteria Extras. BBR and Brutal implementations, adapted from the
upstream MIT-licensed project, live in `internal/congestion` with their
upstream license.

Validate with:

```sh
go test -race ./pkg/net/proxy/hysteria2/... ./pkg/inbound ./pkg/cert ./pkg/net/proxy/tls
python scripts/bench/hysteria2/run.py --official /path/to/hysteria-linux-amd64 --output /tmp/hysteria2-native.json
python scripts/bench/hysteria2/run_hopping.py --official /path/to/hysteria-linux-amd64 --image docker.io/library/debian:trixie-slim --output /tmp/hysteria2-native-hopping.json
```

All published benchmark figures above describe the previous Core-based
implementation. They must not be presented as new results for native HY2.
