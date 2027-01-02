package resolver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
)

// tcpDNSServer answers every query with itself. Each connection is closed after
// perConn answers, or stops answering if silent is set.
type tcpDNSServer struct {
	net.Listener
	conns   atomic.Int32
	queries atomic.Int32
	resumed atomic.Int32
	perConn int
	silent  bool
}

func newTCPDNSServer(t testing.TB, s *tcpDNSServer, config *tls.Config) *tcpDNSServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.Listener = l
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			if config != nil {
				c = tls.Server(c, config)
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *tcpDNSServer) serve(c net.Conn) {
	defer c.Close()
	for i := 0; s.perConn == 0 || i < s.perConn || s.silent; i++ {
		var length [2]byte
		if _, err := io.ReadFull(c, length[:]); err != nil {
			return
		}
		if t, ok := c.(*tls.Conn); ok && i == 0 && t.ConnectionState().DidResume {
			s.resumed.Add(1)
		}
		msg := make([]byte, 2+binary.BigEndian.Uint16(length[:]))
		copy(msg, length[:])
		if _, err := io.ReadFull(c, msg[2:]); err != nil {
			return
		}
		s.queries.Add(1)
		if s.silent && i >= s.perConn {
			continue
		}
		msg[4] |= 0x80 // response
		if _, err := c.Write(msg); err != nil {
			return
		}
	}
}

func tcpClient(t testing.TB, s *tcpDNSServer) *client {
	t.Helper()
	transport, err := NewTCP(Config{Host: s.Addr().String(), Dialer: direct.Default})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(Config{Name: "tcp"}, transport).(*client)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (c *client) ask(t testing.TB, name string) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := c.query(ctx, aQuestion(name)); err != nil {
		t.Fatal(err)
	}
	return time.Since(start)
}

func TestTCPReusesConnections(t *testing.T) {
	s := newTCPDNSServer(t, &tcpDNSServer{}, nil)
	c := tcpClient(t, s)
	for range 5 {
		c.ask(t, "reuse.example.")
	}
	if got := s.conns.Load(); got != 1 {
		t.Fatalf("connections = %d, want 1", got)
	}
	// Concurrent queries do not wait for each other, and few stay idle.
	var wg sync.WaitGroup
	for range 3 * tcpMaxIdleConns {
		wg.Go(func() { c.ask(t, "reuse.example.") })
	}
	wg.Wait()
	transport := c.dialer.(*tcpTransport)
	if n := len(transport.idle); n == 0 || n > tcpMaxIdleConns {
		t.Fatalf("idle connections = %d", n)
	}
	_ = c.Close()
	if len(transport.idle) != 0 {
		t.Fatal("close kept idle connections")
	}
}

func TestTCPRetriesStaleConnections(t *testing.T) {
	for name, s := range map[string]*tcpDNSServer{
		"closed by the server": {perConn: 1},
		"lost without notice":  {perConn: 1, silent: true},
	} {
		t.Run(name, func(t *testing.T) {
			newTCPDNSServer(t, s, nil)
			c := tcpClient(t, s)
			for range 2 {
				c.ask(t, "stale.example.")
			}
			if got := s.conns.Load(); got != 2 {
				t.Fatalf("connections = %d, want 2", got)
			}
		})
	}
}

func TestTCPCancellationInterruptsAndDropsConnection(t *testing.T) {
	s := newTCPDNSServer(t, &tcpDNSServer{silent: true}, nil)
	c := tcpClient(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	if _, err := c.query(ctx, aQuestion("slow.example.")); err == nil {
		t.Fatal("canceled query succeeded")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took %s", elapsed)
	}
	if n := len(c.dialer.(*tcpTransport).idle); n != 0 {
		t.Fatal("a connection with a pending answer is reused")
	}
}

func dotServer(t testing.TB, s *tcpDNSServer) (Transport, *tcpDNSServer) {
	t.Helper()
	ca, err := cert.GenerateCa()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.GenerateServerCert("dns.example")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := leaf.TlsCert()
	if err != nil {
		t.Fatal(err)
	}
	newTCPDNSServer(t, s, &tls.Config{Certificates: []tls.Certificate{pair}})
	transport, err := NewDoT(Config{Host: s.Addr().String(), Servername: "dns.example", Dialer: direct.Default})
	if err != nil {
		t.Fatal(err)
	}
	root, _ := ca.CertBytes()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(root)
	transport.(*tcpTransport).tlsConfig.RootCAs = roots
	t.Cleanup(func() { _ = transport.Close() })
	return transport, s
}

func TestDoTReusesConnectionsAndResumesSessions(t *testing.T) {
	transport, s := dotServer(t, &tcpDNSServer{perConn: 2})
	c := NewClient(Config{Name: "dot"}, transport).(*client)
	for range 4 {
		c.ask(t, "dot.example.")
	}
	if conns, resumed := s.conns.Load(), s.resumed.Load(); conns != 2 || resumed != 1 {
		t.Fatalf("connections = %d, resumed = %d, want 2 and 1", conns, resumed)
	}
}

func BenchmarkDoTQuery(b *testing.B) {
	transport, _ := dotServer(b, &tcpDNSServer{})
	c := NewClient(Config{Name: "dot"}, transport).(*client)
	b.ReportAllocs()
	for b.Loop() {
		c.ask(b, "dot.example.")
	}
}

func BenchmarkLookupIPCached(b *testing.B) {
	s := newTCPDNSServer(b, &tcpDNSServer{}, nil)
	c := tcpClient(b, s)
	lookup := func() { _, _ = c.LookupIP(b.Context(), "cached.example", func(o *netapi.LookupIPOption) {}) }
	lookup()
	b.ReportAllocs()
	for b.Loop() {
		lookup()
	}
}
