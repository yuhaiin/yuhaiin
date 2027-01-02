package lightweight

import (
	"context"
	"net"
	"os"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
)

type stackUDPConn interface {
	net.Conn
	net.PacketConn
}

type packetConn struct {
	stackUDPConn
	ctx        context.Context
	udpAddrMap syncmap.SyncMap[string, *net.UDPAddr]
}

// NewPacketConn lets a stack UDP socket send to domain names, which it resolves
// with ctx, and reports timeouts as os.ErrDeadlineExceeded.
func NewPacketConn(ctx context.Context, conn stackUDPConn) net.PacketConn {
	return &packetConn{stackUDPConn: conn, ctx: ctx}
}

func (w *packetConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	a, err := netapi.ParseSysAddr(addr)
	if err != nil {
		processErr(err)
		return 0, err
	}

	var udpAddr *net.UDPAddr
	if !a.IsFqdn() {
		udpAddr = net.UDPAddrFromAddrPort(a.(netapi.IPAddress).AddrPort())
	} else {
		udpAddr, _, err = w.udpAddrMap.LoadOrCreate(addr.String(), func() (*net.UDPAddr, error) {
			ur, err := netapi.ResolverIP(w.ctx, a.Hostname())
			if err != nil {
				return nil, err
			}

			return ur.RandUDPAddr(a.Port()), nil
		})
		if err != nil {
			return 0, err
		}
	}

	n, err := w.stackUDPConn.WriteTo(buf, udpAddr)
	if err != nil {
		return n, err
	}

	return n, nil
}

func (w *packetConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, addr, err := w.stackUDPConn.ReadFrom(buf)
	processErr(err)
	return n, addr, err
}

func processErr(err error) {
	if err == nil {
		return
	}
	nerr, ok := err.(*net.OpError)
	if ok {
		if nerr.Timeout() {
			nerr.Err = os.ErrDeadlineExceeded
		}
	}
}
