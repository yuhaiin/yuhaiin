package statistics

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/pipe"
	"github.com/Asutorufa/yuhaiin/pkg/net/relay"
)

type halfCloser interface {
	CloseRead() error
	CloseWrite() error
}

func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	client, err = net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err = lis.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	for _, c := range []net.Conn{client, server} {
		if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	return client, server
}

// A server may answer only after the client's EOF. The relay must forward that
// EOF without closing the response direction of the counted connection.
func TestCountedRelayPreservesHalfClose(t *testing.T) {
	client, inbound := tcpPair(t)
	outbound, server := tcpPair(t)
	c, counted := countedTestConn(t, outbound)

	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		relay.Relay(inbound, counted)
		_ = counted.Close()
		_ = inbound.Close()
	}()

	served := make(chan error, 1)
	go func() {
		defer server.Close()
		request, err := io.ReadAll(server)
		if err == nil {
			_, err = server.Write(append([]byte("got:"), request...))
		}
		served <- err
	}()

	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(client)
	if err != nil || string(response) != "got:hello" {
		t.Fatalf("response = %q, %v", response, err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	<-relayed
	if up, down := c.Cache.LoadRunningUpload(), c.Cache.LoadRunningDownload(); up != 5 || down != 9 {
		t.Fatalf("traffic = %d up, %d down, want 5 and 9", up, down)
	}
}

// The buffered wrapper must forward half-close too.
func TestCountedBufferedConnForwardsHalfClose(t *testing.T) {
	peer, raw := pipe.Pipe()
	defer peer.Close()
	_, conn := countedTestConn(t, raw)
	defer conn.Close()
	if _, ok := conn.(*bufferedConn); !ok {
		t.Fatalf("connection = %T, want buffered", conn)
	}
	if err := conn.(halfCloser).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer read = %v, want EOF", err)
	}
	go func() { _, _ = peer.Write([]byte("ok")) }()
	b := make([]byte, 2)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "ok" {
		t.Fatalf("read after CloseWrite = %q, %v", b, err)
	}
}

// Relay closes the whole connection only when half-close reports an error.
func TestCountedConnReportsUnsupportedHalfClose(t *testing.T) {
	peer, raw := net.Pipe()
	defer peer.Close()
	_, conn := countedTestConn(t, raw)
	defer conn.Close()
	half := conn.(halfCloser)
	if err := half.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseWrite = %v", err)
	}
	if err := half.CloseRead(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseRead = %v", err)
	}
}
