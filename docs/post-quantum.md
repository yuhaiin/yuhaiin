# Post-quantum settings

Traffic recorded today could be decrypted later by a quantum computer. yuhaiin
adds ML-KEM-768 next to the classical key exchange wherever the protocol allows
it. A hybrid exchange stays safe as long as either half holds.

Existing configurations keep working without edits. By default a connection uses
a hybrid exchange when the peer supports it and falls back to a classical one
when it does not. `require` refuses the fallback.

## Settings

| Feature | Setting | Values |
| --- | --- | --- |
| TLS, QUIC, Hysteria2, SSH, MASQUE and WARP outbounds | `pq_mode` | `prefer` (default), `require` |
| TLS, QUIC, SSH and other inbounds with a TLS block | `pqMode` | `prefer` (default), `require` |
| DNS resolvers (DoT, DoH, DoH3, DoQ) | `pqMode` | `prefer` (default), `require` |
| HTTP Gateway listener, backend pool and interception | `pqMode` | `prefer` (default), `require` |
| Management HTTPS | `-https-pq-mode` | `prefer` (default), `require` |
| IKEv2 outbound | `post_quantum` | `prefer` (default), `require`, `off` |
| REALITY outbound | `require_pq` | `false` (default), `true` |
| AEAD | `crypto_method` / `cryptoMethod` | see [AEAD](#aead) |
| WireGuard and AmneziaWG | `requirePreSharedKey` | `false` (default), `true` |
| Full backups | `requirePostQuantum` | `false` (default), `true` |

`require` needs TLS 1.3 with X25519MLKEM768 on both ends. A server or client
limited to TLS 1.2 cannot connect. Unknown values are rejected.

A `prefer` connection that falls back is logged at info level as
`connection fell back to a classical key exchange`, at most once every 10
minutes per endpoint. Check for it before switching to `require`. Hysteria2
outbounds cannot report it while they imitate Chrome's handshake, which is their
default. Intercepted Gateway clients are not logged either.

These settings protect the key exchange. TLS certificates are still signed with
classical algorithms, so they do not stop an attacker who already has a quantum
computer from impersonating a server.

The web UI is updated separately from the Core. It offers these settings when
the Core reports the `post-quantum.v1` capability in `frontend.status`.

## REALITY

A new REALITY inbound generates an ML-DSA-65 seed along with its X25519 key.
The inbound shows the matching `mldsa65Verify`; copy it to the client's
`mldsa65_verify`. Existing inbounds do not get a seed on their own, and clients
without `mldsa65_verify` keep connecting.

The ML-DSA signature is hidden in the handshake size of the `dest` site. If that
site's certificate chain is too small, the inbound logs a warning and serves
without ML-DSA; clients that set `mldsa65_verify` then fail. Choose a `dest` with
a larger chain, roughly 3.5 KB or more.

`require_pq` needs `mldsa65_verify` and accepts only an X25519MLKEM768 exchange.

## AEAD

Use `Chacha20Poly1305-MLKEM768` or `XChacha20Poly1305-MLKEM768` for new
configurations. `Chacha20Poly1305` and `XChacha20Poly1305` are unchanged. The
method is not negotiated: set the same one on both ends. The hybrid handshake
rejects peers whose clocks differ by more than 30 seconds.

## WireGuard and AmneziaWG

WireGuard's own handshake is classical. A preshared key protects recorded
traffic if it was exchanged over a safe channel. yuhaiin logs a warning for a
peer without one, and `requirePreSharedKey` turns the warning into an error.
Generate a key with `wg genpsk` and set it on both ends.

[LAN Link](peer-tunnel.md) sets a preshared key up automatically with ML-KEM-768
when both peers support it, and its status then reports `postQuantum`.

## Backups

`yuhaiin recovery keygen` creates a hybrid `age1pq1...` recipient. Classical
`age1...` recipients still work, with a warning, unless `requirePostQuantum` is
set. Archives already written to a classical recipient are not re-encrypted.
