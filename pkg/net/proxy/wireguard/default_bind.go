package wireguard

import (
	"errors"
	"net"
	"syscall"

	"github.com/tailscale/wireguard-go/conn"
)

// portBind reports the port that the base bind listens on. Without IPv6 the
// wireguard-go default bind opens its IPv4 socket but returns port zero, which
// the engine stores: its next rebind would then move to a random port.
type portBind struct{ conn.Bind }

func newDefaultBind() conn.Bind { return &portBind{Bind: conn.NewDefaultBind()} }

func (b *portBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	receivers, actual, err := b.Bind.Open(port)
	if err != nil || actual != 0 {
		return receivers, actual, err
	}
	if port != 0 {
		return receivers, port, nil
	}
	// The ephemeral port is not observable. Choose one and request it instead;
	// another process can take it in between, so retry a bounded number of times.
	for range 16 {
		if err = b.Bind.Close(); err != nil {
			return nil, 0, err
		}
		if port, err = freeUDPPort(); err != nil {
			return nil, 0, err
		}
		if receivers, _, err = b.Bind.Open(port); err == nil {
			return receivers, port, nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
	}
	return nil, 0, err
}

func freeUDPPort() (uint16, error) {
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
