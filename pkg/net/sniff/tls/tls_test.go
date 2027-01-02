package tls

import (
	"crypto/tls"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/net/pipe"
	"github.com/Asutorufa/yuhaiin/pkg/utils/assert"
	utls "github.com/refraction-networking/utls"
)

func TestSniffy(t *testing.T) {
	conn1, conn2 := pipe.Pipe()
	done := make(chan struct{})
	defer func() {
		_ = conn1.Close()
		_ = conn2.Close()
		<-done
	}()
	go func() {
		defer close(done)
		_ = tls.Client(conn1, &tls.Config{
			ServerName: "test-ss",
		}).Handshake()
	}()

	buf := make([]byte, 65535)

	n, err := conn2.Read(buf)
	assert.NoError(t, err)

	assert.Equal(t, "test-ss", Sniff(buf[:n]))
}

func clientHello(t testing.TB, serverName string) []byte {
	t.Helper()
	conn1, conn2 := pipe.Pipe()
	defer conn2.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = tls.Client(conn1, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, NextProtos: []string{"h2"}}).Handshake()
	}()
	buf := make([]byte, 65535)
	n, err := conn2.Read(buf)
	assert.NoError(t, err)
	_ = conn1.Close()
	<-done
	return buf[:n]
}

func TestSniffRejectsIncompleteHello(t *testing.T) {
	hello := clientHello(t, "www.example.com")
	assert.Equal(t, "www.example.com", Sniff(hello))
	for i := range hello {
		if got := Sniff(hello[:i]); got != "" {
			t.Fatalf("%d of %d bytes: %q", i, len(hello), got)
		}
	}
	// An IP address is never sent as a server name.
	assert.Equal(t, "", Sniff(clientHello(t, "192.0.2.1")))
}

// The parser must agree with a full TLS implementation on corrupted input too,
// except that it may find the name in a hello whose other parts are invalid.
func FuzzSniff(f *testing.F) {
	f.Add(clientHello(f, "www.example.com"))
	f.Fuzz(func(t *testing.T, b []byte) {
		got := Sniff(b)
		if len(b) < 5 || b[0] != 0x16 {
			assert.Equal(t, "", got)
			return
		}
		size := int(b[3])<<8 | int(b[4])
		if len(b) < 5+size {
			assert.Equal(t, "", got)
			return
		}
		if hello := utls.UnmarshalClientHello(b[5 : 5+size]); hello != nil {
			assert.Equal(t, hello.ServerName, got)
		}
	})
}

func BenchmarkSniff(b *testing.B) {
	hello := clientHello(b, "www.example.com")
	b.ReportAllocs()
	for b.Loop() {
		Sniff(hello)
	}
}
