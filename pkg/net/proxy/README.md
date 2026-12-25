# Proxy packages

Each directory implements one protocol or transport, usually named after the
type stored in node and inbound configurations. The tree is flat because many
packages have several roles: SSTP, WireGuard and MASQUE, for example, work both
as outbounds and as inbounds.

| Role | Packages |
| --- | --- |
| Proxy protocols | `http`, `hysteria2`, `mixed`, `shadowsocks`, `shadowsocksr`, `socks4a`, `socks5`, `ssh`, `trojan`, `vless`, `vmess`, `yuubinsya` |
| VPN and overlay protocols | `amneziawg`, `anyconnect`, `fortinet`, `globalprotect`, `ikev2`, `l2tp`, `masque`, `nebula`, `openvpn`, `softether`, `sstp`, `tailscale`, `wireguard`, `zerotier` |
| Transports and wrappers | `aead`, `http2`, `mock`, `mux`, `proxyproto`, `quic`, `reality`, `tls`, `websocket` |
| Basic outbounds | `direct`, `drop`, `fixed`, `reject` |
| Capturing and session inbounds | `krunlet`, `redir`, `sshserver`, `tproxy`, `tun` |
| Shared by the VPN protocols | `vpnkit` |

Outbound packages register themselves with `pkg/register`; `pkg/inbound` builds
the inbounds. Code that is neither a protocol nor a transport belongs elsewhere:
`pkg/net/processnet` connects isolated process networks to inbound routing, and
`pkg/net/localwrap` runs local commands in such a network.
