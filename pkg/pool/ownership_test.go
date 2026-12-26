package pool

import (
	"bytes"
	"strings"
	"testing"
)

type recordingPool struct{ returned [][]byte }

func (p *recordingPool) GetBytes(size int) []byte { return make([]byte, size) }
func (p *recordingPool) PutBytes(b []byte)        { p.returned = append(p.returned, b) }

func TestNoCopyBufferKeepsCallerOwnership(t *testing.T) {
	for name, use := range map[string]func(*Buffer){
		"reset":  func(b *Buffer) { b.Reset() },
		"drain":  func(b *Buffer) { _, _ = b.Read(make([]byte, 512)) },
		"shrink": func(b *Buffer) { _, _ = b.Read(make([]byte, 100)); b.Truncate(1) },
		"grow":   func(b *Buffer) { _, _ = b.Write(make([]byte, 512)) },
	} {
		t.Run(name, func(t *testing.T) {
			p := &recordingPool{}
			b := NewBUfferNoCopy(bytes.Repeat([]byte{1}, 512))
			b.Pool = p
			use(b)
			if len(p.returned) != 0 {
				t.Fatal("caller-owned bytes were returned to the pool")
			}

			// Storage the buffer allocated for itself is still pooled.
			b.Reset()
			_, _ = b.Write(make([]byte, 256))
			before := len(p.returned)
			b.Reset()
			if len(p.returned) != before+1 {
				t.Fatal("pooled bytes were not returned")
			}
		})
	}
}

func TestBufioReaderSizes(t *testing.T) {
	for _, size := range []int{1, 15, 16, 4096, maxPooledBytes, maxPooledBytes + 1} {
		r := GetBufioReader(strings.NewReader("x"), size)
		if r.Size() < size {
			t.Errorf("size %d: got %d", size, r.Size())
		}
		if b, err := r.ReadByte(); err != nil || b != 'x' {
			t.Errorf("size %d: read %q, %v", size, b, err)
		}
		PutBufioReader(r)
	}
}
