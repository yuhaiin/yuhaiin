package wireguard

import (
	"net"
	"slices"
	"syscall"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
)

// portlessBind behaves like the default bind on a host without IPv6.
type portlessBind struct {
	conn.Bind
	opened []uint16
	closed int
	busy   int
}

func (b *portlessBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.opened = append(b.opened, port)
	if port != 0 && b.busy > 0 {
		b.busy--
		return nil, 0, &net.OpError{Op: "listen", Err: syscall.EADDRINUSE}
	}
	return []conn.ReceiveFunc{nil}, 0, nil
}
func (b *portlessBind) Close() error { b.closed++; return nil }

func TestPortBindWithoutIPv6(t *testing.T) {
	base := &portlessBind{}
	if _, port, err := (&portBind{base}).Open(51820); err != nil || port != 51820 || !slices.Equal(base.opened, []uint16{51820}) {
		t.Fatalf("configured port: %d, %v, opened %v", port, err, base.opened)
	}
	base = &portlessBind{busy: 2}
	receivers, port, err := (&portBind{base}).Open(0)
	if err != nil || port == 0 || len(receivers) != 1 {
		t.Fatalf("ephemeral port: %d, %v", port, err)
	}
	if len(base.opened) != 4 || base.opened[3] != port || base.closed != 3 {
		t.Fatalf("opened %v, closed %d times, reported %d", base.opened, base.closed, port)
	}
}

func TestDefaultBindKeepsPortAcrossRebind(t *testing.T) {
	bind := newDefaultBind()
	_, first, err := bind.Open(0)
	if err != nil || first == 0 {
		t.Fatalf("port %d: %v", first, err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	_, second, err := bind.Open(first)
	if err != nil || second != first {
		t.Fatalf("rebound from %d to %d: %v", first, second, err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
}
