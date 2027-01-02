package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/dialer"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/tailscale/wireguard-go/conn"
)

var _ conn.Endpoint = (*Endpoint)(nil)

type Endpoint netip.AddrPort

func (e Endpoint) ClearSrc()           {}
func (e Endpoint) SrcToString() string { return "" }
func (e Endpoint) DstToString() string { return (netip.AddrPort)(e).String() }
func (e Endpoint) DstToBytes() []byte {
	data, _ := (netip.AddrPort)(e).MarshalBinary()
	return data
}
func (e Endpoint) DstIP() netip.Addr { return (netip.AddrPort)(e).Addr() }
func (e Endpoint) SrcIP() netip.Addr { return netip.Addr{} }

// ClientBind is the UDP transport of a WireGuard client.
type ClientBind struct {
	// Listen opens the UDP socket; nil means dialer.ListenPacket.
	Listen    func(context.Context, string, string, ...func(*dialer.Options)) (net.PacketConn, error)
	active    atomic.Pointer[bindSocket]
	stopped   atomic.Bool
	changed   func(*bindSocket)
	conn      net.PacketConn
	batchConn *Batch

	openAddr atomic.Pointer[net.UDPAddr]
	reserved []byte
	mu       sync.Mutex
}

type bindSocket struct {
	conn    net.PacketConn
	udp     addrPortConn // conn, if it can do without allocating addresses
	batch   *Batch
	invalid atomic.Bool
}

type addrPortConn interface {
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
}

func NewClientBind(reserved []byte) *ClientBind { return &ClientBind{reserved: reserved} }

// SetEndpoint sets the address that selects the outgoing interface.
func (n *ClientBind) SetEndpoint(endpoint netip.AddrPort) {
	n.openAddr.Store(net.UDPAddrFromAddrPort(endpoint))
}

// Endpoint returns the address last given to SetEndpoint or parsed from the
// configuration, or nil.
func (n *ClientBind) Endpoint() *net.UDPAddr { return n.openAddr.Load() }

// Socket returns the open UDP socket, or nil.
func (n *ClientBind) Socket() net.PacketConn {
	if state := n.active.Load(); state != nil {
		return state.conn
	}
	return nil
}

func (n *ClientBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addrPort, err := netip.ParseAddrPort(s)
	if err == nil {
		n.openAddr.Store(net.UDPAddrFromAddrPort(addrPort))
		return Endpoint(addrPort), nil
	}

	ipStr, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}

	portNum, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := netapi.Bootstrap().LookupIP(ctx, ipStr)
	if err != nil {
		return nil, err
	}

	ip, ok := netip.AddrFromSlice(ips.PreferAAAA())
	if !ok {
		return nil, errors.New("failed to parse ip: " + ipStr)
	}

	n.openAddr.Store(net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(portNum))))

	return Endpoint(netip.AddrPortFrom(ip.Unmap(), uint16(portNum))), nil
}

// Open create a local udp listener
//
// because we don't read any wireguard config, so ignore the port here
// and we create udp listener by ourselves
func (bind *ClientBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	state, err := bind.connect()
	if err != nil {
		return nil, 0, err
	}

	addr, err := netapi.ParseSysAddr(state.conn.LocalAddr())
	if err != nil {
		return nil, 0, err
	}

	if bind.BatchSize() > 1 {
		return []conn.ReceiveFunc{func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
			return bind.receiveBatchFrom(state.batch, slab, packets)
		}}, addr.Port(), nil
	}

	var last conn.Endpoint // nearly always the one peer
	return []conn.ReceiveFunc{func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		n, from, err := state.receive(slab)
		if err != nil {
			return 0, err
		}
		if last == nil || last.(Endpoint) != Endpoint(from) {
			last = Endpoint(from)
		}
		packets[0] = conn.ReceivedPacket{Size: n, Endpoint: last}
		return 1, nil
	}}, addr.Port(), nil
}

func (bind *ClientBind) Close() error {
	bind.mu.Lock()
	old := bind.active.Swap(nil)
	if old != nil {
		bind.conn, bind.batchConn = nil, nil
	}
	bind.mu.Unlock()
	if old != nil {
		_ = old.conn.Close()
		if old.batch != nil {
			_ = old.batch.Close()
		}
	}
	return nil
}

func (bind *ClientBind) connect() (*bindSocket, error) {
	if bind.stopped.Load() {
		return nil, net.ErrClosed
	}
	if state := bind.active.Load(); state != nil {
		return state, nil
	}

	bind.mu.Lock()
	defer bind.mu.Unlock()

	if bind.stopped.Load() {
		return nil, net.ErrClosed
	}
	if state := bind.active.Load(); state != nil {
		return state, nil
	}

	state := &bindSocket{conn: bind.conn} // preconfigured transports in tests
	if state.conn == nil {
		listen := bind.Listen
		if listen == nil {
			listen = dialer.ListenPacket
		}
		pc, err := listen(context.TODO(), "udp", "", func(o *dialer.Options) {
			o.PacketConnHintAddress = bind.openAddr.Load()
			if bind.changed != nil {
				o.OnNetworkInvalidated = func() { bind.changed(state) }
			}
		})
		if err != nil {
			return nil, err
		}
		state.conn = pc
	}

	bind.conn = state.conn
	state.udp, _ = state.conn.(addrPortConn)

	if bind.BatchSize() > 1 {
		state.batch = NewIPv6Batch(8, state.conn)
		bind.batchConn = state.batch
	}
	bind.active.Store(state)

	return state, nil
}

func (bind *ClientBind) receiveBatchFrom(batch *Batch, slab []byte, packets []conn.ReceivedPacket) (n int, err error) {

	bufs := make([][]byte, len(packets))
	sizes := make([]int, len(packets))
	eps := make([]conn.Endpoint, len(packets))
	packetSize := len(slab) / len(packets)
	for i := range bufs {
		bufs[i] = slab[i*packetSize : (i+1)*packetSize]
	}
	n, err = batch.ReadBatch(bufs, sizes, eps)
	for i := range n {
		packets[i] = conn.ReceivedPacket{Offset: i * packetSize, Size: sizes[i], Endpoint: eps[i]}
	}
	return n, err
}

func (s *bindSocket) receive(b []byte) (n int, from netip.AddrPort, err error) {
	if s.udp != nil {
		n, from, err = s.udp.ReadFromUDPAddrPort(b)
	} else {
		var addr net.Addr
		if n, addr, err = s.conn.ReadFrom(b); err == nil {
			from, err = parseAddrPort(addr)
		}
	}
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	if n > 3 {
		clear(b[1:4]) // reserved by cloudflare-warp
	}
	return n, from, nil
}

func (bind *ClientBind) Send(buffs [][]byte, endpoint conn.Endpoint, offset int) error {
	ep, ok := endpoint.(Endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	state, err := bind.connect()
	if err != nil {
		return err
	}

	if len(bind.reserved) == 3 {
		for _, buff := range buffs {
			if len(buff) > offset+3 {
				// the reserved only for cloudflare-warp
				copy(buff[offset+1:], bind.reserved)
			}
		}
	}

	addr := netip.AddrPort(ep)
	if state.udp != nil && state.batch == nil {
		for _, buff := range buffs {
			if _, err := state.udp.WriteToUDPAddrPort(buff[offset:], addr); err != nil {
				return err
			}
		}
		return nil
	}

	uaddr := net.UDPAddrFromAddrPort(addr)
	if state.batch != nil {
		return state.batch.WriteBatch(buffs, uaddr, offset)
	}
	for _, buff := range buffs {
		if _, err := state.conn.WriteTo(buff[offset:], uaddr); err != nil {
			return err
		}
	}
	return nil
}

func (bind *ClientBind) SetMark(mark uint32) error { return nil }

func (bind *ClientBind) BatchSize() int {
	// Batched writes used to break connections to cloudflare-warp, for a reason
	// that is not known. Verify against it before enabling them again.
	//
	// if runtime.GOOS == "linux" {
	// 	return 8
	// }
	return 1
}
