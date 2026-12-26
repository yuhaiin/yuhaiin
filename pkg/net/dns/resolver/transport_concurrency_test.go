package resolver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/svcb"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
)

var errTestTimeout = errors.New("test timeout")

func aQuestion(name string) netapi.DNSQuestion {
	return netapi.DNSQuestion{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}
}

func TestSharedQuerySurvivesOwnerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		c := NewClient(Config{Name: "shared"}, TransportFunc(func(ctx context.Context, req *Request) (*dns.Msg, error) {
			if attempts.Add(1) == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return recoveryResponse(req), nil
		}))
		defer c.Close()

		ownerCtx, cancel := context.WithCancel(t.Context())
		ownerErr := make(chan error, 1)
		go func() { _, err := c.Raw(ownerCtx, aQuestion("shared.example.")); ownerErr <- err }()
		synctest.Wait()
		for range 10 {
			go func() {
				if _, err := c.Raw(t.Context(), aQuestion("shared.example.")); err != nil {
					t.Errorf("waiter inherited the owner's cancellation: %v", err)
				}
			}()
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if err := <-ownerErr; !errors.Is(err, context.Canceled) {
			t.Fatalf("owner: %v", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want one takeover", got)
		}
	})
}

func TestCacheIgnoresNameCase(t *testing.T) {
	attempts := 0
	c := NewClient(Config{Name: "case"}, TransportFunc(func(_ context.Context, req *Request) (*dns.Msg, error) {
		attempts++
		return recoveryResponse(req), nil
	}))
	defer c.Close()
	for _, name := range []string{"case.example.", "CaSe.Example."} {
		if _, err := c.Raw(t.Context(), aQuestion(name)); err != nil {
			t.Fatal(err)
		}
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want a cache hit", attempts)
	}
}

func TestIPHintKeepsLiveAnswer(t *testing.T) {
	c := NewClient(Config{Name: "hint"}, TransportFunc(func(_ context.Context, req *Request) (*dns.Msg, error) {
		return recoveryResponse(req), nil
	})).(*client)
	defer c.Close()
	hint := &svcb.IPV4HINT{Hint: []netip.Addr{netip.MustParseAddr("198.51.100.9")}}
	cached := func(name string) netip.Addr {
		msg, ok := c.rawStore.Load(CacheKeyFromQuestion(aQuestion(name)))
		if !ok {
			return netip.Addr{}
		}
		return msg.Answer[0].(*dns.A).Addr
	}

	if _, err := c.Raw(t.Context(), aQuestion("live.example.")); err != nil {
		t.Fatal(err)
	}
	c.iphintToCache("live.example.", 300, hint)
	if got := cached("live.example."); got != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("hint replaced the authoritative answer: %v", got)
	}
	c.iphintToCache("short.example.", 1, hint)
	if got := cached("short.example."); got.IsValid() {
		t.Fatalf("cached a hint with TTL 1: %v", got)
	}
	c.iphintToCache("new.example.", 300, hint)
	if got := cached("new.example."); got != hint.Hint[0] {
		t.Fatalf("hint not cached: %v", got)
	}
}

func TestTruncatedRetryDoesNotMutateSharedRequest(t *testing.T) {
	var slow sync.WaitGroup
	slow.Add(1)
	fastDone := make(chan struct{})
	var once sync.Once
	group, err := NewGroup(
		TransportFunc(func(_ context.Context, req *Request) (*dns.Msg, error) {
			if req.Truncated {
				return nil, errTestTimeout
			}
			defer slow.Done()
			<-fastDone // ignores cancellation, like a blocked write
			for range 1000 {
				if req.Truncated {
					t.Error("request changed while in use")
					break
				}
			}
			return nil, errTestTimeout
		}),
		TransportFunc(func(_ context.Context, req *Request) (*dns.Msg, error) {
			msg := recoveryResponse(req)
			msg.Truncated = !req.Truncated
			if req.Truncated {
				once.Do(func() { close(fastDone) })
			}
			return msg, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(Config{Name: "group"}, group)
	defer c.Close()
	if _, err := c.Raw(t.Context(), aQuestion("tc.example.")); err != nil {
		t.Fatal(err)
	}
	slow.Wait()
}

func TestUDPSessionDropsFinishedQuery(t *testing.T) {
	s := &udpSession{pending: make(map[*udpresp]struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	r := &udpresp{ctx: ctx, cancel: cancel}
	cancel() // the query ended after loopWrite dequeued it
	if err := s.add(r); !errors.Is(err, errQueryDone) || len(s.pending) != 0 {
		t.Fatalf("err=%v pending=%d", err, len(s.pending))
	}
}

func TestUDPDuplicateKeyWaitersAreIndependent(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	tr, err := NewDoU(Config{Host: server.LocalAddr().String(), Dialer: direct.Default})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	u := tr.(*udp)

	question := aQuestion("MiXed.example.")
	wire := &dns.Msg{ID: 7, RecursionDesired: true, Question: []dns.RR{question.RR()}}
	data, err := netapi.PackDNSWire(wire)
	if err != nil {
		t.Fatal(err)
	}
	req := &Request{dnsRequestBytes: data, Question: question, ID: 7}
	receive := func() net.Addr {
		t.Helper()
		_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, addr, err := server.ReadFrom(make([]byte, 1500))
		if err != nil {
			t.Fatal(err)
		}
		return addr
	}

	ownerCtx, cancelOwner := context.WithCancel(t.Context())
	defer cancelOwner()
	ownerDone := make(chan error, 1)
	go func() { _, err := u.Do(ownerCtx, req); ownerDone <- err }()
	receive()
	waiterCtx, cancelWaiter := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelWaiter()
	type result struct {
		msg *dns.Msg
		err error
	}
	waiter := make(chan result, 1)
	go func() { msg, err := u.Do(waiterCtx, req); waiter <- result{msg, err} }()

	// A waiter that leaves must not take the owner's query with it.
	gone, cancelGone := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelGone()
	if _, err := u.Do(gone, req); err == nil {
		t.Fatal("unanswered query succeeded")
	}
	resp, ok := u.sender.Load(udpCacheKey(7, question))
	if !ok {
		t.Fatal("query unpublished")
	}
	session := resp.session.Load()
	session.mu.Lock()
	_, pending := session.pending[resp]
	session.mu.Unlock()
	if !pending || resp.ctx.Err() != nil {
		t.Fatal("leaving waiter removed the owner's query")
	}

	// An owner that leaves must not fail the waiter, which asks again.
	cancelOwner()
	if err := <-ownerDone; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	addr := receive()
	answer := &dns.Msg{ID: 7, Response: true, Question: []dns.RR{aQuestion("mixed.example.").RR()}}
	data, err = netapi.PackDNSWire(answer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.WriteTo(data, addr); err != nil {
		t.Fatal(err)
	}
	// The answer also proves that a lowercased echo still matches.
	if r := <-waiter; r.err != nil || r.msg.ID != 7 {
		t.Fatalf("waiter: %v, %v", r.msg, r.err)
	}
}

type closeTrackingConn struct {
	net.PacketConn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.PacketConn.Close()
}

type trackingPacketProxy struct {
	netapi.Proxy
	dials atomic.Int32
	conn  atomic.Pointer[closeTrackingConn]
}

func (p *trackingPacketProxy) PacketConn(ctx context.Context, addr netapi.Address) (net.PacketConn, error) {
	p.dials.Add(1)
	c, err := p.Proxy.PacketConn(ctx, addr)
	if err != nil {
		return nil, err
	}
	conn := &closeTrackingConn{PacketConn: c}
	p.conn.Store(conn)
	return conn, nil
}

func TestDoQCloseInterruptsDialAndRejectsNewOnes(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	proxy := &trackingPacketProxy{Proxy: direct.Default}
	tr, err := NewDoQ(Config{Host: silent.LocalAddr().String(), Servername: "dns.example", Dialer: proxy})
	if err != nil {
		t.Fatal(err)
	}
	d := tr.(*doq)
	dialErr := make(chan error, 1)
	go func() { _, err := d.initSession(context.Background()); dialErr <- err }()
	_ = silent.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := silent.ReadFrom(make([]byte, 1500)); err != nil {
		t.Fatal(err)
	}

	// The unanswered handshake holds mu until it is interrupted.
	closed := make(chan struct{})
	go func() { defer close(closed); _ = d.Close() }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close waited for the handshake")
	}
	if err := <-dialErr; err == nil {
		t.Fatal("dial survived Close")
	}
	if !proxy.conn.Load().closed.Load() || d.conn != nil || d.connection != nil {
		t.Fatal("closed transport retained its socket")
	}
	if _, err := d.initSession(t.Context()); !errors.Is(err, net.ErrClosed) || proxy.dials.Load() != 1 {
		t.Fatalf("dialed after Close: err=%v dials=%d", err, proxy.dials.Load())
	}
}
