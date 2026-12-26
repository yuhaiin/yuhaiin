package resolver

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
)

type pipeProxy struct {
	netapi.Proxy
	conn net.Conn
}

func (p pipeProxy) Conn(context.Context, netapi.Address) (net.Conn, error) { return p.conn, nil }

func TestTCPSendsLengthAndQueryTogether(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		_, _ = tcpDo(t.Context(), netapi.EmptyAddr, Config{Dialer: pipeProxy{conn: client}}, nil, &Request{dnsRequestBytes: []byte("query")})
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	// A pipe returns at most one write per read.
	buf := make([]byte, 64)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != 7 || binary.BigEndian.Uint16(buf) != 5 || string(buf[2:n]) != "query" {
		t.Fatalf("first write: %q", buf[:n])
	}
}

type stallingResolver struct {
	netapi.Resolver
	stall   sync.Once
	started chan struct{}
}

func (r *stallingResolver) LookupIP(ctx context.Context, _ string, _ ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	first := false
	r.stall.Do(func() { first = true })
	if first {
		close(r.started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &netapi.IPs{A: []net.IP{net.IPv4(127, 0, 0, 1)}}, nil
}

func (r *stallingResolver) Close() error { return nil }

func TestUDPServerLookupDoesNotBlockOtherQueries(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			buf[2] |= 0x80 // response
			_, _ = server.WriteTo(buf[:n], from)
		}
	}()
	resolver := &stallingResolver{started: make(chan struct{})}
	netapi.SetBootstrap(resolver)
	t.Cleanup(func() { netapi.SetBootstrap(Internet) })
	_, port, _ := net.SplitHostPort(server.LocalAddr().String())
	transport, err := NewDoU(Config{Host: net.JoinHostPort("dns.example", port), Dialer: direct.Default})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(Config{Name: "udp"}, transport)
	defer c.Close()

	stalled, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { _, err := c.Raw(stalled, aQuestion("first.example.")); result <- err }()
	<-resolver.started
	ctx, cancelSecond := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancelSecond()
	if _, err := c.Raw(ctx, aQuestion("second.example.")); err != nil {
		t.Errorf("second query waited for the lookup of the first: %v", err)
	}
	// The lookup ends with the query that needs it.
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Error("canceled query succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Error("cancellation did not reach the lookup")
	}
}
