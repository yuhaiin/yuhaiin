// Package client defines what the VPN protocol engines hand to the outbound
// adapter: a running Session and the addressing that the server assigned.
package client

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// ErrAuth wraps a handshake failure caused by rejected credentials.
var ErrAuth = errors.New("authentication failed")

// WrapAuth reports err as ErrAuth when it matches one of the protocol's own
// sentinels, and returns it untouched otherwise.
func WrapAuth(err error, sentinels ...error) error {
	for _, s := range sentinels {
		if errors.Is(err, s) {
			return fmt.Errorf("%w: %w", ErrAuth, err)
		}
	}
	return err
}

// DefaultTunnelMTU leaves room for the encapsulation on a 1500-byte path.
const DefaultTunnelMTU = 1400

// Result is the inner configuration that the server assigned.
type Result struct {
	AssignedIP  net.IP
	Netmask     net.IP
	AssignedIP6 net.IP
	// Prefix6 is AssignedIP6's prefix length.
	Prefix6 int
	DNS     []net.IP
	MTU     int
}

// Session is a running tunnel. Close is safe to call from any goroutine; Wait
// blocks until the tunnel ends or ctx is cancelled.
type Session interface {
	Wait(ctx context.Context) error
	Close() error
}
