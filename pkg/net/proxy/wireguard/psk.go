package wireguard

import (
	"encoding/base64"
	"fmt"

	"github.com/Asutorufa/yuhaiin/pkg/log"
)

// CheckPreSharedKey reports whether a peer may be used without a preshared key,
// the only part of the WireGuard handshake that resists a quantum computer. The
// all-zero key counts as missing, because WireGuard treats it as no key.
func CheckPreSharedKey(protocol string, peer int, key string, require bool) error {
	if raw, err := base64.StdEncoding.DecodeString(key); err != nil {
		return fmt.Errorf("%s: peer %d preSharedKey: %w", protocol, peer, err)
	} else if len(raw) == 32 && [32]byte(raw) != [32]byte{} {
		return nil
	}
	if require {
		return fmt.Errorf("%s: peer %d has no preSharedKey, which requirePreSharedKey demands", protocol, peer)
	}
	log.Warn("WireGuard peer has no preshared key; recorded traffic is not protected against quantum computers", "protocol", protocol, "peer", peer)
	return nil
}
