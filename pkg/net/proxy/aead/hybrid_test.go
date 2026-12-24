package aead

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/utils/system"
)

var allMethods = []CryptoMethod{
	CryptoMethodChacha20Poly1305, CryptoMethodXChacha20Poly1305,
	CryptoMethodChacha20Poly1305MLKEM768, CryptoMethodXChacha20Poly1305MLKEM768,
}

func testPipe(t testing.TB) (client, server net.Conn) {
	client, server = net.Pipe()
	t.Cleanup(func() { _, _ = client.Close(), server.Close() })
	deadline := time.Now().Add(10 * time.Second)
	_, _ = client.SetDeadline(deadline), server.SetDeadline(deadline)
	return client, server
}

// tamperConn passes each written message through edit.
type tamperConn struct {
	net.Conn
	edit func([]byte) []byte
}

func (c tamperConn) Write(p []byte) (int, error) {
	if _, err := c.Conn.Write(c.edit(bytes.Clone(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func handshakePair(t testing.TB, client, server net.Conn, clientHS, serverHS *encryptedHandshaker) (c, s net.Conn, clientErr, serverErr error) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if s, serverErr = serverHS.Handshake(server); serverErr != nil {
			_ = server.Close()
		}
	}()
	if c, clientErr = clientHS.Handshake(client); clientErr != nil {
		_ = client.Close()
	}
	<-done
	return c, s, clientErr, serverErr
}

func TestStreamRoundTrip(t *testing.T) {
	for _, method := range allMethods {
		t.Run(string(method), func(t *testing.T) {
			rawClient, rawServer := testPipe(t)
			c, s, clientErr, serverErr := handshakePair(t, rawClient, rawServer,
				NewHandshaker(false, []byte("password"), method), NewHandshaker(true, []byte("password"), method))
			if clientErr != nil || serverErr != nil {
				t.Fatalf("handshake: client=%v server=%v", clientErr, serverErr)
			}
			_, _ = rawClient.SetDeadline(time.Now().Add(10*time.Second)), rawServer.SetDeadline(time.Now().Add(10*time.Second))
			for _, direction := range []struct{ from, to net.Conn }{{c, s}, {s, c}} {
				// More than one record, so the nonces advance.
				payload := make([]byte, 200000)
				rand.Read(payload)
				go func() { _, _ = direction.from.Write(payload) }()
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(direction.to, got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatal("payload differs")
				}
			}
		})
	}
}

func TestHybridHandshakeRejects(t *testing.T) {
	const method = CryptoMethodChacha20Poly1305MLKEM768
	flip := func(offset int) func([]byte) []byte {
		return func(p []byte) []byte {
			p[offset] ^= 1
			return p
		}
	}
	keep := func(p []byte) []byte { return p }
	for _, tt := range []struct {
		name         string
		serverMethod CryptoMethod
		password     string
		clientEdit   func([]byte) []byte
		serverEdit   func([]byte) []byte
		clientOnly   bool
	}{
		{name: "wrong password", password: "other"},
		{name: "client salt", clientEdit: flip(0)},
		{name: "client time", clientEdit: flip(hybridSaltSize)},
		{name: "client X25519 key", clientEdit: flip(hybridSaltSize + hybridTimeSize)},
		{name: "client ML-KEM key", clientEdit: flip(hybridKEMOffset)},
		{name: "client MAC", clientEdit: flip(hybridClientHelloSize - 1)},
		{name: "server salt", serverEdit: flip(0), clientOnly: true},
		{name: "server X25519 key", serverEdit: flip(hybridSaltSize + hybridTimeSize), clientOnly: true},
		{name: "server ML-KEM ciphertext", serverEdit: flip(hybridKEMOffset), clientOnly: true},
		{name: "server MAC", serverEdit: flip(hybridServerHelloSize - 1), clientOnly: true},
		{name: "legacy server", serverMethod: CryptoMethodChacha20Poly1305},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rawClient, rawServer := testPipe(t)
			clientEdit, serverEdit, password, serverMethod := keep, keep, "password", method
			if tt.clientEdit != nil {
				clientEdit = tt.clientEdit
			}
			if tt.serverEdit != nil {
				serverEdit = tt.serverEdit
			}
			if tt.password != "" {
				password = tt.password
			}
			if tt.serverMethod != "" {
				serverMethod = tt.serverMethod
			}
			_, _, clientErr, serverErr := handshakePair(t, tamperConn{rawClient, clientEdit}, tamperConn{rawServer, serverEdit},
				NewHandshaker(false, []byte(password), method), NewHandshaker(true, []byte("password"), serverMethod))
			if clientErr == nil {
				t.Error("client accepted the handshake")
			}
			if !tt.clientOnly && serverErr == nil {
				t.Error("server accepted the handshake")
			}
		})
	}
}

func TestHybridHandshakeTruncated(t *testing.T) {
	h := NewHandshaker(false, []byte("password"), CryptoMethodChacha20Poly1305MLKEM768)
	for _, size := range []int{0, hybridSaltSize, hybridKEMOffset, hybridClientHelloSize - 1} {
		client, server := testPipe(t)
		go func() {
			_, _ = client.Write(make([]byte, size))
			_ = client.Close()
		}()
		if _, err := NewHandshaker(true, []byte("password"), CryptoMethodChacha20Poly1305MLKEM768).Handshake(server); err == nil {
			t.Errorf("server accepted %d bytes", size)
		}
		client, server = testPipe(t)
		go func() {
			_, _ = io.ReadFull(server, make([]byte, hybridClientHelloSize))
			_, _ = server.Write(make([]byte, min(size, hybridServerHelloSize-1)))
			_ = server.Close()
		}()
		if _, err := h.Handshake(client); err == nil {
			t.Errorf("client accepted %d bytes", size)
		}
	}
}

func TestHybridHelloTimestamp(t *testing.T) {
	h := NewHandshaker(true, []byte("password"), CryptoMethodChacha20Poly1305MLKEM768)
	for _, tt := range []struct {
		offset int64
		ok     bool
	}{{0, true}, {-20, true}, {20, true}, {-60, false}, {60, false}} {
		// A correctly authenticated message with another time.
		hello := make([]byte, hybridClientHelloSize-32)
		rand.Read(hello)
		binary.BigEndian.PutUint64(hello[hybridSaltSize:], uint64(system.NowUnix()+tt.offset))
		stream, macKey, err := h.helloKeys(hybridClientLabel, hello[:hybridSaltSize])
		if err != nil {
			t.Fatal(err)
		}
		stream.XORKeyStream(hello[hybridSaltSize:], hello[hybridSaltSize:])
		hello = append(hello, helloMAC(macKey, nil, hello)...)
		if _, _, err := h.openHello(hybridClientLabel, nil, hello); (err == nil) != tt.ok {
			t.Errorf("offset %ds: err = %v", tt.offset, err)
		}
	}
}

// A connection that failed the handshake must never carry plaintext.
func TestServerConnKeepsHandshakeError(t *testing.T) {
	for _, method := range allMethods {
		client, server := testPipe(t)
		go func() { _, _ = client.Write(make([]byte, 4096)) }()
		conn := (&Server{crypto: NewHandshaker(true, []byte("password"), method)}).Handshake(server)
		buf := make([]byte, 16)
		for range 2 {
			if n, err := conn.Read(buf); err == nil || n != 0 {
				t.Fatalf("%s: Read = %d, %v after a failed handshake", method, n, err)
			}
		}
		if _, err := conn.Write(buf); err == nil {
			t.Fatalf("%s: Write succeeded after a failed handshake", method)
		}
	}
}

func TestContractCryptoMethod(t *testing.T) {
	for value, want := range map[string]CryptoMethod{
		"AeadCryptoMethod_Chacha20Poly1305":  CryptoMethodChacha20Poly1305,
		"AeadCryptoMethod_XChacha20Poly1305": CryptoMethodXChacha20Poly1305,
		"XChacha20Poly1305":                  CryptoMethodXChacha20Poly1305,
		"Chacha20Poly1305-MLKEM768":          CryptoMethodChacha20Poly1305MLKEM768,
		"XChacha20Poly1305-MLKEM768":         CryptoMethodXChacha20Poly1305MLKEM768,
	} {
		if got := contractCryptoMethod(value); got != want {
			t.Errorf("%s = %s, want %s", value, got, want)
		}
	}
	for _, value := range []string{"", "unknown"} {
		h := NewHandshaker(false, nil, contractCryptoMethod(value))
		if h.hybrid || h.aead != Aead(Chacha20poly1305) {
			t.Errorf("%q no longer resolves to the legacy default", value)
		}
	}
}

func BenchmarkHandshake(b *testing.B) {
	for _, method := range allMethods {
		b.Run(string(method), func(b *testing.B) {
			client := NewHandshaker(false, []byte("password"), method)
			server := NewHandshaker(true, []byte("password"), method)
			b.ReportAllocs()
			for b.Loop() {
				rawClient, rawServer := net.Pipe()
				_, _, clientErr, serverErr := handshakePair(b, rawClient, rawServer, client, server)
				if clientErr != nil || serverErr != nil {
					b.Fatal(clientErr, serverErr)
				}
				_, _ = rawClient.Close(), rawServer.Close()
			}
		})
	}
}
