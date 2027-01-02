package netapi

import (
	"context"
	"errors"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxyauth"
	"io"
	"net"
	"sync/atomic"
	"syscall"

	"github.com/Asutorufa/yuhaiin/pkg/pool"
	"github.com/Asutorufa/yuhaiin/pkg/utils/system"
)

type Server interface {
	io.Closer
}

type PacketListener interface {
	Server
	Packet(context.Context) (net.PacketConn, error)
}

type StreamListener interface {
	Server
	net.Listener
}

type Listener interface {
	PacketListener
	StreamListener
	Server
}

type listener struct {
	p PacketListener
	net.Listener
}

func NewListener[T net.Listener](s T, p PacketListener) Listener {
	return &listener{p: p, Listener: s}
}

func (w *listener) SyscallConn() (syscall.RawConn, error) {
	if s, ok := w.Listener.(syscall.Conn); ok {
		return s.SyscallConn()
	}
	return nil, syscall.EOPNOTSUPP
}

func (w *listener) Packet(ctx context.Context) (net.PacketConn, error) {
	if w.p == nil {
		return nil, errors.New("packet listener is nil")
	}

	return w.p.Packet(ctx)
}

func (w *listener) Close() error {
	var err error

	if w.p != nil {
		if er := w.p.Close(); er != nil {
			err = errors.Join(err, er)
		}
	}

	if w.Listener != nil {
		if er := w.Listener.Close(); er != nil {
			err = errors.Join(err, er)
		}
	}

	return err
}

type Accepter interface {
	Server
	Interface() string
}

type EmptyInterface struct{}

func (EmptyInterface) Interface() string { return "" }

type Handler interface {
	HandleStream(*StreamMeta)
	HandlePacket(*Packet)
	HandlePing(*PingMeta)
}

type ChannelHandler struct {
	ctx    context.Context
	stream chan *StreamMeta
	packet chan *Packet
	ping   chan *PingMeta
}

func NewChannelHandler(ctx context.Context) *ChannelHandler {
	return &ChannelHandler{
		ctx:    ctx,
		stream: make(chan *StreamMeta, system.Procs),
		packet: make(chan *Packet, system.Procs),
		ping:   make(chan *PingMeta, system.Procs),
	}
}

func (h *ChannelHandler) HandleStream(s *StreamMeta) {
	select {
	case <-h.ctx.Done():
	case h.stream <- s:
	}
}

func (h *ChannelHandler) HandlePacket(p *Packet) {
	select {
	case <-h.ctx.Done():
	case h.packet <- p:
	}
}

func (h *ChannelHandler) HandlePing(p *PingMeta) {
	select {
	case <-h.ctx.Done():
	case h.ping <- p:
	}
}

func (h *ChannelHandler) Stream() <-chan *StreamMeta { return h.stream }
func (h *ChannelHandler) Packet() <-chan *Packet     { return h.packet }
func (h *ChannelHandler) Ping() <-chan *PingMeta     { return h.ping }

type PingMeta struct {
	Identity    *proxyauth.Identity
	Source      net.Addr
	Destination Address
	WriteBack   func(uint64, error) error
	InboundName string
	InboundID   string
}

type StreamMeta struct {
	Identity *proxyauth.Identity
	// ProcessScope resolves source sockets inside an isolated network
	// namespace. Nil means the host namespace.
	ProcessScope ProcessDumper
	Source       net.Addr
	Destination  net.Addr
	Inbound      net.Addr

	Src     net.Conn
	Address Address

	InboundName string
	InboundID   string

	DnsRequest bool
}

// ErrUndeliverableDatagram marks a packet-local writeback failure. The reply
// transport is still usable and must not be closed merely because one datagram
// has invalid addresses, exceeds MTU, or cannot enter a bounded output queue.
var ErrUndeliverableDatagram = errors.New("undeliverable UDP datagram")

type WriteBack interface {
	WriteBack(b []byte, addr net.Addr) (int, error)
}

// ContextWriteBack allows transports that may block to interrupt a reply when
// its NAT source is closed or migrates to another inbound transport.
type ContextWriteBack interface {
	WriteBackContext(context.Context, []byte, net.Addr) (int, error)
}

type WriteBackContextFunc func(context.Context, []byte, net.Addr) (int, error)

func (f WriteBackContextFunc) WriteBack(b []byte, addr net.Addr) (int, error) {
	return f(context.Background(), b, addr)
}
func (f WriteBackContextFunc) WriteBackContext(ctx context.Context, b []byte, addr net.Addr) (int, error) {
	return f(ctx, b, addr)
}

type WriteBackFunc func(b []byte, addr net.Addr) (int, error)

func (f WriteBackFunc) WriteBack(b []byte, addr net.Addr) (int, error) { return f(b, addr) }

type Packet struct {
	Identity *proxyauth.Identity
	// ProcessScope resolves source sockets inside an isolated network
	// namespace and separates NAT sources that share an address. It must be
	// a comparable (pointer) value. Nil means the host namespace.
	ProcessScope ProcessDumper
	src          net.Addr
	dst          Address
	writeBack    WriteBack
	inboundName  string
	inboundID    string
	// Payload is released when ref count is negative, get it by [Packet.GetPayload]
	// ! DON'T use Payload directly
	payload   []byte
	MigrateID uint64

	payloadRef atomic.Int32
	dnsRequest bool
}

func WithDNSRequest(b bool) func(*Packet) {
	return func(packet *Packet) {
		packet.dnsRequest = b
	}
}

func WithMigrateID(id uint64) func(*Packet) {
	return func(p *Packet) {
		p.MigrateID = id
	}
}

func WithInboundName(name string) func(*Packet) {
	return func(p *Packet) {
		p.inboundName = name
	}
}

func WithInboundID(id string) func(*Packet) { return func(p *Packet) { p.inboundID = id } }

// SetInbound names the inbound that received the packet.
func (p *Packet) SetInbound(name, id string) { p.inboundName, p.inboundID = name, id }

func NewPacket(src net.Addr, dst Address, payload []byte, writeBack WriteBack, opts ...func(*Packet)) *Packet {
	pp := &Packet{
		src:       src,
		dst:       dst,
		writeBack: writeBack,
		payload:   payload,
	}

	for _, v := range opts {
		v(pp)
	}

	return pp
}

// ReplyWriter identifies the inbound transport independently of its remote
// address: multiplexed streams can share that address while requiring migration.
func (p *Packet) ReplyWriter() WriteBack { return p.writeBack }

func (p *Packet) Src() net.Addr       { return p.src }
func (p *Packet) Dst() Address        { return p.dst }
func (p *Packet) InboundName() string { return p.inboundName }
func (p *Packet) InboundID() string   { return p.inboundID }
func (p *Packet) IsDNSRequest() bool  { return p.dnsRequest }

// GetPayload returns nil once the last reference is released.
func (p *Packet) GetPayload() []byte {
	if p.payloadRef.Load() < 0 {
		return nil
	}
	return p.payload
}

// addRef reports the new count, or false if the payload is already released.
func (p *Packet) addRef(delta int32) (int32, bool) {
	for {
		ref := p.payloadRef.Load()
		if ref < 0 {
			return ref, false
		}
		if p.payloadRef.CompareAndSwap(ref, ref+delta) {
			return ref + delta, true
		}
	}
}

func (p *Packet) IncRef() { p.addRef(1) }

func (p *Packet) DecRef() {
	// The count starts at 0 for the creator's reference, so the payload is
	// released when it becomes negative. p.payload is never written again:
	// GetPayload may still run concurrently.
	if ref, ok := p.addRef(-1); ok && ref < 0 {
		pool.PutBytes(p.payload)
	}
}

func (p *Packet) WriteBack(b []byte, addr net.Addr) (int, error) {
	return p.writeBack.WriteBack(b, addr)
}

// WriteBackContext uses cancellation when the inbound supports it. Legacy
// WriteBack implementations must arrange for their own bounded writes.
func (p *Packet) WriteBackContext(ctx context.Context, b []byte, addr net.Addr) (int, error) {
	return WriteBackContext(ctx, p.writeBack, b, addr)
}

// WriteBackContext is [Packet.WriteBackContext] for a writer that outlives its
// packet, see [Packet.ReplyWriter].
func WriteBackContext(ctx context.Context, w WriteBack, b []byte, addr net.Addr) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if writer, ok := w.(ContextWriteBack); ok {
		return writer.WriteBackContext(ctx, b, addr)
	}
	return w.WriteBack(b, addr)
}

type DNSRawRequest struct {
	// Done is called once after an accepted request ends. A cache/local hit may
	// complete synchronously before DoDatagram returns.
	// The caller retains ownership on a synchronous DoDatagram error.
	Done      func(error)
	WriteBack func([]byte) error
	Question  *Packet
	// Trace is an optional history observation started by the caller. Once
	// DoDatagram is called the DNS agent finishes it, including on a
	// synchronous error; the caller must not finish it afterwards.
	Trace       *DNSTrace
	Stream      bool
	ForceFakeIP bool
}

type DNSStreamRequest struct {
	Conn net.Conn
	// Trace follows the DNSRawRequest.Trace ownership rule.
	Trace       *DNSTrace
	ForceFakeIP bool
}

type DNSAgent interface {
	Server
	DoStream(context.Context, *DNSStreamRequest) error
	DoDatagram(context.Context, *DNSRawRequest) error
}

type ChannelStreamListener struct {
	ctx     context.Context
	cancel  context.CancelFunc
	channel chan net.Conn
	addr    net.Addr
}

func NewChannelStreamListener(addr net.Addr) *ChannelStreamListener {
	ctx, cancel := context.WithCancel(context.Background())
	return &ChannelStreamListener{
		addr:    addr,
		ctx:     ctx,
		cancel:  cancel,
		channel: make(chan net.Conn, system.Procs),
	}
}

func (c *ChannelStreamListener) Accept() (net.Conn, error) {
	select {
	case <-c.ctx.Done():
		return nil, c.ctx.Err()

	case conn := <-c.channel:
		return conn, nil
	}
}

func (c *ChannelStreamListener) NewConn(conn net.Conn) {
	select {
	case <-c.ctx.Done():
		_ = conn.Close()
	case c.channel <- conn:
	}
}

func (c *ChannelStreamListener) Close() error {
	c.cancel()
	return nil
}

func (c *ChannelStreamListener) Addr() net.Addr { return c.addr }

type errCountListener struct {
	net.Listener
	errCount atomic.Int64
	maxError int64
}

func NewErrCountListener(l net.Listener, maxError int64) *errCountListener {
	return &errCountListener{
		Listener: l,
		maxError: maxError,
	}
}

func (l *errCountListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil, err
			}

			if l.errCount.Add(1) > l.maxError {
				return nil, err
			}

			continue
		}

		return conn, err
	}
}
