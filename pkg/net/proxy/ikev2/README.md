# IKEv2 outbound

The client negotiates IKEv2/IPsec and carries TCP and UDP proxy traffic through
an in-process ESP tunnel.

```json
{
  "type": "ikev2",
  "ikev2": {
    "gateway": "vpn.example.com",
    "local_id": "alice@example.com",
    "server_id": "vpn.example.com",
    "psk": "YOUR_SECRET",
    "username": "alice",
    "password": "YOUR_SECRET",
    "tcp": false,
    "mtu": 1400
  }
}
```

`gateway`, `local_id`, and `psk` are required. `username` and `password` enable
EAP-MSCHAPv2 when the server requires it; the PSK still authenticates the
server. `server_id` optionally pins the expected server identity. UDP/NAT-T is
the default. Set `tcp` only when the gateway supports RFC 8229 TCP
encapsulation. `mtu` optionally lowers the server's recommended tunnel MTU.

`post_quantum` controls the hybrid ML-KEM-768 key exchange (RFC 9370). `prefer`,
the default, offers it and falls back when the gateway declines. `require` fails
instead of falling back. `off` never offers it, for gateways that mishandle the
extra proposal.

EAP-MSCHAPv2 is a legacy method whose required DES/SHA-1 challenge algorithms
are weak and allow offline password guessing. Enable it only when the gateway
requires it, and use a strong, unique password. The PSK does not remove this
password risk; prefer a stronger EAP method when the gateway supports one.

The contract-level node currently exposes PSK and EAP authentication. The
lower-level Go client also supports certificate authentication, rekey tuning,
and IP-TFS options.
