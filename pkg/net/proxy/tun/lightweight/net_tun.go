package lightweight

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/Asutorufa/yuhaiin/pkg/contract/transport"

	"github.com/tailscale/wireguard-go/tun"
)

// netTunBatchSize packets of an Internet MTU fit wireguard-go's read slab.
const netTunBatchSize = 64

// NetTun connects the shared BBR v3 lightweight IP stack to a VPN's
// packet interface. The engine's own goroutines drive the stack: they take
// packets from its output queue and run its input, without a hand-over.
type NetTun struct {
	stack        *Stack
	events       chan tun.Event
	mtu          int
	hasV4, hasV6 bool
	closeOnce    sync.Once
	closeErr     error
}

func NewNetTun(localAddresses []netip.Prefix, mtu int) (*NetTun, error) {
	return newNetTun(localAddresses, mtu, false, nil)
}

// NewNetTunWithCongestionControl overrides the RemoteTunnel profile's
// default congestion control for controlled interoperability testing.
func NewNetTunWithCongestionControl(localAddresses []netip.Prefix, mtu int, algorithm string) (*NetTun, error) {
	return newNetTun(localAddresses, mtu, false, &transport.TCPSettings{CongestionControl: algorithm})
}

// NewInboundNetTun terminates arbitrary routed client destinations
// entirely in the in-memory lightweight TCP/IP stack. It never opens a system TUN.
func NewInboundNetTun(localAddresses []netip.Prefix, mtu int, tcp *transport.TCPSettings) (*NetTun, error) {
	return newNetTun(localAddresses, mtu, true, tcp)
}

func newNetTun(localAddresses []netip.Prefix, mtu int, inbound bool, tcp *transport.TCPSettings) (*NetTun, error) {
	if mtu == 0 {
		mtu = 1500
	}
	dev := &NetTun{events: make(chan tun.Event, 1), mtu: mtu}
	addresses := make([]netip.Addr, 0, len(localAddresses))
	for _, prefix := range localAddresses {
		if !prefix.IsValid() {
			return nil, errors.New("lightweight: invalid local address")
		}
		ip := prefix.Addr().Unmap()
		addresses = append(addresses, ip)
		dev.hasV4 = dev.hasV4 || ip.Is4()
		dev.hasV6 = dev.hasV6 || ip.Is6()
	}
	var err error
	dev.stack, err = newStack(Config{Addresses: addresses, MTU: mtu, Profile: RemoteTunnel, Promiscuous: inbound, ForwardUDP: inbound, CongestionControl: tcpSettings(tcp).CongestionControl, LossRecovery: tcpSettings(tcp).LossRecovery}, nil)
	if err != nil {
		return nil, err
	}
	dev.events <- tun.EventUp
	return dev, nil
}

// Stack is the already-running userspace protocol stack behind this packet link.
func (n *NetTun) Stack() *Stack { return n.stack }

// StackDiagnostic samples an assigned tunnel without creating or dialing it.
func (n *NetTun) StackDiagnostic(limit int) StackDiagnostics {
	if n == nil || n.stack == nil {
		return StackDiagnostics{}
	}
	return n.stack.DiagnosticSnapshot(limit)
}

func (n *NetTun) Name() (string, error)    { return "lightweight", nil }
func (n *NetTun) File() *os.File           { return nil }
func (n *NetTun) Events() <-chan tun.Event { return n.events }
func (n *NetTun) BatchSize() int           { return netTunBatchSize }

func (n *NetTun) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	if len(packets) == 0 || len(slab) < 2*tun.ReadPacketSpacing {
		return 0, tun.ErrTooManySegments
	}
	// Take no more than fits. Packets never exceed the MTU, but a single one
	// may still fit a smaller slab.
	fits := (len(slab) - tun.ReadPacketSpacing) / (n.mtu + tun.ReadPacketSpacing)
	var batch [netTunBatchSize]*ownedBuffer
	count, err := n.stack.takeOutput(batch[:min(len(batch), len(packets), max(fits, 1))])
	if err != nil {
		return 0, err
	}
	offset := tun.ReadPacketSpacing
	read := 0
	for _, b := range batch[:count] {
		packet := outputBytes(b)
		if len(packet)+tun.ReadPacketSpacing > len(slab)-offset {
			err = tun.ErrTooManySegments
		} else {
			packets[read] = tun.ReadPacket{Offset: offset, Size: copy(slab[offset:], packet)}
			offset += len(packet) + tun.ReadPacketSpacing
			read++
		}
		b.release()
	}
	return read, err
}

func (n *NetTun) Write(buffers [][]byte, offset int) (int, error) {
	for _, b := range buffers {
		if offset < 0 || offset > len(b) {
			return 0, io.ErrShortBuffer
		}
	}
	count := 0
	for _, b := range buffers {
		if len(b) == offset {
			continue
		}
		if err := n.stack.inject(b[offset:]); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// InjectPacket delivers one decrypted IP packet into the lightweight stack.
// Unlike Write (the WireGuard TUN interface), this flows from the tunnel engine
// toward local TCP/UDP sockets, rather than from sockets toward the engine.
// It does not retain b.
func (n *NetTun) InjectPacket(b []byte) error { return n.stack.inject(b) }

// ReadPacket bridges the incompatible TUN APIs of different WireGuard engines.
func (n *NetTun) ReadPacket(b []byte) (int, error) {
	var batch [1]*ownedBuffer
	if _, err := n.stack.takeOutput(batch[:]); err != nil {
		return 0, err
	}
	defer batch[0].release()
	packet := outputBytes(batch[0])
	if len(packet) > len(b) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, packet), nil
}
func (n *NetTun) Flush() error      { return nil }
func (n *NetTun) MTU() (int, error) { return n.mtu, nil }
func (n *NetTun) HasV4() bool       { return n.hasV4 }
func (n *NetTun) HasV6() bool       { return n.hasV6 }
func (n *NetTun) Close() error {
	n.closeOnce.Do(func() { n.closeErr = n.stack.Close(); close(n.events) })
	return n.closeErr
}

func (n *NetTun) DialContextTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if addr == nil {
		return nil, errors.New("lightweight: nil TCP destination")
	}
	ap := addr.AddrPort()
	return n.stack.DialContextTCP(ctx, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
}

func (n *NetTun) ListenTCP(addr *net.TCPAddr) (*TCPListener, error) {
	if addr == nil || len(addr.IP) == 0 {
		port := 0
		if addr != nil {
			port = addr.Port
		}
		if port < 0 || port > 65535 {
			return nil, errors.New("lightweight: invalid TCP port")
		}
		if n.hasV6 {
			return n.stack.ListenDualTCP(uint16(port))
		}
		return n.stack.ListenTCP(netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port)))
	}
	ap := addr.AddrPort()
	return n.stack.ListenTCP(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
}

func (n *NetTun) DialUDP(local, remote *net.UDPAddr) (*UDPConn, error) {
	var la, ra netip.AddrPort
	if remote != nil {
		ra = remote.AddrPort()
		ra = netip.AddrPortFrom(ra.Addr().Unmap(), ra.Port())
		if !ra.IsValid() {
			return nil, errors.New("lightweight: invalid UDP destination")
		}
	}
	if local != nil && len(local.IP) > 0 {
		la = local.AddrPort()
		la = netip.AddrPortFrom(la.Addr().Unmap(), la.Port())
		if !la.IsValid() {
			return nil, errors.New("lightweight: invalid UDP source")
		}
	}
	if !la.IsValid() && !ra.IsValid() {
		port := 0
		if local != nil {
			port = local.Port
		}
		if port < 0 || port > 65535 {
			return nil, errors.New("lightweight: invalid UDP port")
		}
		if n.hasV6 {
			return n.stack.ListenDualUDP(uint16(port))
		}
		return n.stack.ListenUDP(netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port)))
	}
	if !la.IsValid() && local != nil {
		if local.Port < 0 || local.Port > 65535 {
			return nil, errors.New("lightweight: invalid UDP port")
		}
		ip := netip.IPv6Unspecified()
		if ra.Addr().Is4() {
			ip = netip.IPv4Unspecified()
		}
		la = netip.AddrPortFrom(ip, uint16(local.Port))
	}
	return n.stack.DialUDP(la, ra)
}

// NewNetTunWithTCP configures inner TCP without changing the
// VPN carrier's own congestion control or packet interface.
func NewNetTunWithTCP(addresses []netip.Prefix, mtu int, tcp *transport.TCPSettings) (*NetTun, error) {
	return newNetTun(addresses, mtu, false, tcp)
}
func tcpSettings(tcp *transport.TCPSettings) transport.TCPSettings {
	if tcp == nil {
		return transport.TCPSettings{}
	}
	return *tcp
}

// ValidateTCPSettings rejects unknown algorithms before remote authentication.
func ValidateTCPSettings(tcp *transport.TCPSettings) error {
	cfg := tcpSettings(tcp)
	return ValidateConfig(Config{Profile: RemoteTunnel, CongestionControl: cfg.CongestionControl, LossRecovery: cfg.LossRecovery})
}
