# Post-quantum protection

Traffic recorded today could be decrypted later by a quantum computer. yuhaiin
adds ML-KEM-768 next to the classical key exchange wherever the protocol allows
it. A hybrid exchange stays safe as long as either half holds.

This is automatic. A connection uses a hybrid exchange when the peer supports it
and falls back to a classical one when it does not. There is no setting to turn
it on, off, or to forbid the fallback.

| Feature | Behavior |
| --- | --- |
| TLS, QUIC, Hysteria2, MASQUE, WARP, DNS (DoT, DoH, DoH3, DoQ), HTTP Gateway, management HTTPS | prefers X25519MLKEM768 in TLS 1.3 |
| SSH outbound and inbound | prefers `mlkem768x25519-sha256` |
| IKEv2 outbound | offers ML-KEM-768 (RFC 9370) first, then the classical proposals |
| LAN Link | agrees on a WireGuard preshared key with ML-KEM-768 |

Some protocols need key material or a method that both ends share. These
existing fields carry it:

| Feature | Field |
| --- | --- |
| [AEAD](#aead) | `crypto_method` / `cryptoMethod` |
| [REALITY](#reality) | `mldsa65Seed` on the inbound, `mldsa65_verify` on the outbound |
| [WireGuard and AmneziaWG](#wireguard-and-amneziawg) | `preSharedKey` |
| [Full backups](#backups) | an `age1pq1...` `recipient` |

These features protect the key exchange. TLS certificates are usually still
signed with classical algorithms, so they do not stop an attacker who already has
a quantum computer from impersonating a server.

## Check for a fallback

- TLS, QUIC, DNS and SSH log `connection fell back to a classical key exchange`
  at info level, at most once every 10 minutes per endpoint. Hysteria2 outbounds
  cannot report it while they imitate Chrome's handshake, which is their default.
  Intercepted Gateway clients are not logged.
- IKEv2 logs a warning when the gateway declines ML-KEM-768.
- REALITY logs a classical exchange at debug level, because the `dest` site
  decides it.
- LAN Link reports `postQuantum` in its status.
- A WireGuard or AmneziaWG peer without a preshared key and a full backup with a
  classical recipient log a warning.

## Upgrade from `pq_mode`

Earlier versions had a `pq_mode` / `pqMode` field. It is now ignored, and it
disappears from a configuration the next time that is saved. `prefer` was already
the default. `require` is no longer enforced: such a connection now falls back to
a classical exchange and logs it, instead of failing.

## Upgrade `tls_auto` and client TLS settings

These fields are also gone. Configurations that still carry them keep loading,
and the next save drops them.

- `tls_auto` uses one CA, `caCertBase64` and `caKeyBase64`. `cas` and
  `caAlgorithm` are ignored, and a new CA is always ECDSA. A saved RSA, ECDSA,
  Ed25519 or ML-DSA CA keeps working. Clients that trust only a CA from `cas`
  must trust the remaining one instead. An inbound that has only `cas` does not
  start until it is saved again, which generates a CA.
- `ech.pq` is ignored. A new ECH key uses X25519, because clients without the
  hybrid KEM cannot connect with a hybrid one. A saved hybrid key keeps working.
- A client `tls` layer is always on, so `enable` is gone. A layer saved with
  `"enable": false` passed traffic through unchanged; it is read as a `none`
  layer, which does the same.
- The client `ca_cert` is one PEM bundle instead of a list. A saved list is
  joined into one bundle. Earlier versions cannot read the new form, for example
  from a share link.

## REALITY

A new REALITY inbound generates an ML-DSA-65 seed along with its X25519 key.
The inbound shows the matching `mldsa65Verify`; copy it to the client's
`mldsa65_verify`. Existing inbounds do not get a seed on their own, and clients
without `mldsa65_verify` keep connecting.

The ML-DSA signature is hidden in the handshake size of the `dest` site. If that
site's certificate chain is too small, the inbound logs a warning and serves
without ML-DSA; clients that set `mldsa65_verify` then fail. Choose a `dest` with
a larger chain, roughly 3.5 KB or more.

## AEAD

Use `Chacha20Poly1305-MLKEM768` or `XChacha20Poly1305-MLKEM768` for new
configurations. `Chacha20Poly1305` and `XChacha20Poly1305` are unchanged. The
method is not negotiated: set the same one on both ends. The hybrid handshake
rejects peers whose clocks differ by more than 30 seconds.

The web UI is updated separately from the Core. It offers these methods when the
Core reports the `post-quantum.v1` capability in `frontend.status`.

## WireGuard and AmneziaWG

WireGuard's own handshake is classical. A preshared key protects recorded
traffic if it was exchanged over a safe channel. Generate a key with `wg genpsk`
and set it on both ends. [LAN Link](peer-tunnel.md) does this on its own when
both peers support it.

## Backups

`yuhaiin recovery keygen` creates a hybrid `age1pq1...` recipient. Classical
`age1...` recipients still work, with a warning. Archives already written to a
classical recipient are not re-encrypted.
