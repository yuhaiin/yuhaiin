package obfs

import (
	"bytes"
	"golang.org/x/crypto/blake2b"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSalamanderUDP(t *testing.T) {
	s, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	client, err := WrapPacketConnSalamander(c, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := WrapPacketConnSalamander(s, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	payload := []byte("native HY2 salamander")
	if n, err := client.WriteTo(payload, s.LocalAddr()); err != nil || n != len(payload) {
		t.Fatalf("send %d, %v", n, err)
	}
	var buf [2048]byte
	n, addr, err := server.ReadFrom(buf[:])
	if err != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("receive %d, %v", n, err)
	}
	if _, err := server.WriteTo(payload, addr); err != nil {
		t.Fatal(err)
	}
	n, _, err = client.ReadFrom(buf[:])
	if err != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("reply %d, %v", n, err)
	}
}
func TestPasswordTooShort(t *testing.T) {
	if _, err := WrapPacketConnSalamander(nil, []byte("bad")); err == nil {
		t.Fatal("accepted weak password")
	}
}

// memoryConn hands written packets back to the reader.
type memoryConn struct {
	net.PacketConn
	packet []byte
}

func (c *memoryConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.packet = append(c.packet[:0], b...)
	return len(b), nil
}
func (c *memoryConn) ReadFrom(b []byte) (int, net.Addr, error) {
	return copy(b, c.packet), nil, nil
}

// The wire format is [salt:8][payload XOR repeated BLAKE2b-256(password||salt)].
func TestSalamanderWireFormat(t *testing.T) {
	for _, password := range []string{"pass", strings.Repeat("long", 64)} {
		for _, size := range []int{1, 31, 32, 33, 255, 256, 257, 1400, 9000} {
			raw := &memoryConn{}
			conn, err := WrapPacketConnSalamander(raw, []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i * 7)
			}
			if n, err := conn.WriteTo(payload, nil); err != nil || n != size {
				t.Fatalf("write = %d, %v", n, err)
			}
			key := blake2b.Sum256(append([]byte(password), raw.packet[:saltSize]...))
			for i, v := range raw.packet[saltSize:] {
				if v^key[i%len(key)] != payload[i] {
					t.Fatalf("size %d: wrong byte %d", size, i)
				}
			}
			got := make([]byte, size)
			if n, _, err := conn.ReadFrom(got); err != nil || !bytes.Equal(got[:n], payload) {
				t.Fatalf("read = %d, %v", n, err)
			}
		}
	}
}

func BenchmarkSalamander(b *testing.B) {
	conn, err := WrapPacketConnSalamander(&memoryConn{}, []byte("benchmark password"))
	if err != nil {
		b.Fatal(err)
	}
	payload, buf := make([]byte, 1400), make([]byte, 1400)
	b.SetBytes(2 * int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		_, _ = conn.WriteTo(payload, nil)
		_, _, _ = conn.ReadFrom(buf)
	}
}
