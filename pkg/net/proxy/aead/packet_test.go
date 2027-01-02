package aead

import (
	crand "crypto/rand"
	"io"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/fixed"
	"github.com/Asutorufa/yuhaiin/pkg/utils/assert"
)

func TestEncodePacket(t *testing.T) {
	for _, method := range [...]Aead{
		Chacha20poly1305,
		XChacha20poly1305,
	} {
		password := make([]byte, rand.IntN(60000))
		_, _ = io.ReadFull(crand.Reader, password)
		auth, err := newAead(method, password)
		assert.NoError(t, err)

		data := make([]byte, rand.IntN(60000))
		_, _ = io.ReadFull(crand.Reader, data)

		buf := make([]byte, auth.NonceSize()+auth.Overhead()+len(data))
		encode, err := encryptPacket(buf, data, auth)
		assert.NoError(t, err)

		decoded, err := decryptPacket(encode, auth)
		assert.NoError(t, err)
		assert.MustEqual(t, data, decoded)
	}
}

func BenchmarkEncodePacket(b *testing.B) {
	password := make([]byte, rand.IntN(60000))
	_, _ = io.ReadFull(crand.Reader, password)

	run := func(b *testing.B, method Aead, size int) {
		auth, err := newAead(method, password)
		assert.NoError(b, err)

		data := make([]byte, size)
		_, _ = io.ReadFull(crand.Reader, data)

		buf := make([]byte, auth.NonceSize()+auth.Overhead()+len(data))
		encode, err := encryptPacket(buf, data, auth)
		assert.NoError(b, err)

		decoded, err := decryptPacket(encode, auth)
		assert.NoError(b, err)
		assert.MustEqual(b, data, decoded)
	}

	b.Run("chacha20", func(b *testing.B) {
		for i := 1; b.Loop(); i++ {
			run(b, Chacha20poly1305, i)
		}
	})

	b.Run("xchacha20", func(b *testing.B) {
		for i := 1; b.Loop(); i++ {
			run(b, XChacha20poly1305, i)
		}
	})
}

func TestPacket(t *testing.T) {
	s, err := fixed.NewServer(fixed.ServerConfig{
		Host:    ":12345",
		Control: fixed.ControlDisableTCP,
	})
	assert.NoError(t, err)

	as, err := NewServer(Config{
		Password:     "123456",
		CryptoMethod: string(CryptoMethodXChacha20Poly1305),
	}, s)
	assert.NoError(t, err)

	pc, err := as.Packet(t.Context())
	assert.NoError(t, err)
	defer pc.Close()

	go func() {
		var buf [1024]byte
		for {
			n, addr, err := pc.ReadFrom(buf[:])
			if err != nil {
				break
			}

			t.Log("read from", addr, "data", string(buf[:n]))
		}
	}()

	fp, err := fixed.NewClient(fixed.Config{Host: "127.0.0.1", Port: int32(12345)}, nil)
	assert.NoError(t, err)
	defer fp.Close()

	ac, err := NewClient(Config{
		Password:     "123456",
		CryptoMethod: string(CryptoMethodXChacha20Poly1305),
	}, fp)
	assert.NoError(t, err)
	defer ac.Close()

	client, err := ac.PacketConn(t.Context(), netapi.EmptyAddr)
	assert.NoError(t, err)
	defer client.Close()

	_, err = client.WriteTo([]byte("hello"), netapi.EmptyAddr)
	assert.NoError(t, err)

	time.Sleep(time.Second)
}
