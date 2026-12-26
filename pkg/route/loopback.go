package route

import (
	"net"
	"net/netip"
	"os"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/route/processpath"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
)

var myPath string

// loopbackPaths compares executable paths with the same rules as process
// lists: case-insensitive on Windows, " (deleted)" ignored on Linux.
var loopbackPaths = processpath.HostSyntax()
var myPid uint

func init() {
	myPath, _ = os.Executable()
	myPid = uint(os.Getpid())
}

type LoopbackDetector struct {
	connStore syncmap.SyncMap[netip.AddrPort, *wrapCloseConn]
}

func NewLoopback() *LoopbackDetector {
	return &LoopbackDetector{}
}

func (l *LoopbackDetector) IsLoopback(ctx *netapi.Context, path string, pid uint) bool {
	// skip for test ownself latency?
	if ctx.GetFakeIP() == nil && ctx.GetHosts() == nil {
		ad, err := netapi.ParseSysAddr(ctx.Destination)
		if err == nil && ad.IsFqdn() {
			return false
		}
	}

	if myPath == "" {
		return false
	}

	if !loopbackPaths.Equal(path, myPath) {
		return false
	}

	if pid == 0 || myPid == 0 {
		return true
	} else {
		return pid == myPid
	}
}

func (l *LoopbackDetector) Cycle(meta *netapi.Context, addr netapi.Address) bool {
	if meta.GetInbound() == nil {
		return false
	}

	inbound, err := netapi.ParseSysAddr(meta.GetInbound())
	if err != nil {
		return false
	}

	return inbound.Comparable() == addr.Comparable()
}

func (l *LoopbackDetector) NewConn(conn net.Conn) net.Conn {
	localAddr, err := netapi.ParseSysAddr(conn.LocalAddr())
	if err != nil {
		return conn
	}

	if localAddr.IsFqdn() {
		return conn
	}

	ipAddr, ok := localAddr.(netapi.IPAddress)
	if !ok {
		return conn
	}

	key := ipAddr.AddrPort()
	w := &wrapCloseConn{Conn: conn}
	// The port can be reused as soon as the socket is closed, so only remove
	// this connection's own entry.
	w.f = func() { l.connStore.CompareAndDelete(key, w) }
	l.connStore.Store(key, w)
	return w
}

type wrapCloseConn struct {
	net.Conn
	f func()
}

func (w *wrapCloseConn) Close() error {
	err := w.Conn.Close()
	w.f()
	return err
}

func (l *LoopbackDetector) CheckConnLoopback(meta *netapi.StreamMeta) bool {
	srcAddr, err := netapi.ParseSysAddr(meta.Source)
	if err != nil {
		return false
	}

	if srcAddr.IsFqdn() {
		return false
	}

	ipAddr, ok := srcAddr.(netapi.IPAddress)
	if !ok {
		return false
	}
	_, ok = l.connStore.Load(ipAddr.AddrPort())

	return ok
}
