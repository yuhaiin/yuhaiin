package vmess

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"
	"testing/iotest"
)

func testAEAD(t testing.TB) (cipher.AEAD, []byte) {
	t.Helper()
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead, make([]byte, 16)
}

// Chunks must survive any combination of write size, read size and transport
// fragmentation.
func TestStreamRoundTrip(t *testing.T) {
	aead, iv := testAEAD(t)
	payload := make([]byte, 100_000)
	for i := range payload {
		payload[i] = byte(rand.Uint32())
	}
	transports := map[string]func(io.Reader) io.Reader{
		"whole": func(r io.Reader) io.Reader { return r },
		"half":  iotest.HalfReader,
		"byte":  iotest.OneByteReader,
		"eof":   iotest.DataErrReader,
	}
	for name, transport := range transports {
		for _, writeSize := range []int{1000, 8192, 20_000, 100_000} {
			for _, readSize := range []int{1, 100, 16 << 10, 64 << 10} {
				t.Run(fmt.Sprintf("%s/%d/%d", name, writeSize, readSize), func(t *testing.T) {
					for kind, pair := range map[string]struct {
						w func(io.Writer) io.Writer
						r func(io.Reader) io.Reader
					}{
						"aead": {
							func(w io.Writer) io.Writer { return AEADWriter(w, aead, iv) },
							func(r io.Reader) io.Reader { return AEADReader(r, aead, iv) },
						},
						"chunked": {
							func(w io.Writer) io.Writer { return ChunkedWriter(w) },
							func(r io.Reader) io.Reader { return ChunkedReader(r) },
						},
					} {
						var wire bytes.Buffer
						w := pair.w(&wire)
						for rest := payload; len(rest) > 0; {
							n := min(writeSize, len(rest))
							if got, err := w.Write(rest[:n]); err != nil || got != n {
								t.Fatalf("%s write = %d, %v", kind, got, err)
							}
							rest = rest[n:]
						}
						var got bytes.Buffer
						r := pair.r(transport(&wire))
						if _, err := io.CopyBuffer(struct{ io.Writer }{&got}, struct{ io.Reader }{r}, make([]byte, readSize)); err != nil {
							t.Fatalf("%s read: %v", kind, err)
						}
						if !bytes.Equal(got.Bytes(), payload) {
							t.Fatalf("%s: got %d bytes, not the %d sent", kind, got.Len(), len(payload))
						}
					}
				})
			}
		}
	}
}

func BenchmarkAEADStream(b *testing.B) {
	aead, iv := testAEAD(b)
	payload := make([]byte, 32<<10)
	b.Run("write", func(b *testing.B) {
		w := AEADWriter(io.Discard, aead, iv)
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		for b.Loop() {
			_, _ = w.Write(payload)
		}
	})
	b.Run("read", func(b *testing.B) {
		// Nonces repeat after 1<<16 chunks, so one recording can be replayed.
		var wire bytes.Buffer
		w := AEADWriter(&wire, aead, iv)
		for range 64 {
			_, _ = w.Write(payload)
		}
		buf := make([]byte, 32<<10)
		b.SetBytes(64 * int64(len(payload)))
		b.ReportAllocs()
		for b.Loop() {
			r := AEADReader(bytes.NewReader(wire.Bytes()), aead, iv)
			for {
				if _, err := r.Read(buf); err != nil {
					break
				}
			}
		}
	})
}
