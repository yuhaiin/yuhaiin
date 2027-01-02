package aead

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"testing/iotest"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestStreamReaderRoundTrip(t *testing.T) {
	aead, err := chacha20poly1305.New(make([]byte, chacha20poly1305.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("0123456789abcdef"), 10_000)
	for name, transport := range map[string]func(io.Reader) io.Reader{
		"whole": func(r io.Reader) io.Reader { return r },
		"half":  iotest.HalfReader,
		"byte":  iotest.OneByteReader,
	} {
		for _, writeSize := range []int{1, 1000, 160_000} {
			for _, readSize := range []int{7, 1018, 32 << 10} {
				t.Run(fmt.Sprintf("%s/%d/%d", name, writeSize, readSize), func(t *testing.T) {
					data := payload[:min(len(payload), 2000*writeSize)]
					var wire bytes.Buffer
					w := NewWriter(&wire, make([]byte, aead.NonceSize()), aead, 0x3fff)
					for rest := data; len(rest) > 0; {
						n := min(writeSize, len(rest))
						if _, err := w.Write(rest[:n]); err != nil {
							t.Fatal(err)
						}
						rest = rest[n:]
					}
					r := NewReader(transport(&wire), make([]byte, aead.NonceSize()), aead, 0x3fff)
					var got bytes.Buffer
					if _, err := io.CopyBuffer(struct{ io.Writer }{&got}, struct{ io.Reader }{r}, make([]byte, readSize)); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got.Bytes(), data) {
						t.Fatalf("got %d bytes, not the %d sent", got.Len(), len(data))
					}
				})
			}
		}
	}
}

type countingReader struct {
	io.Reader
	reads int
}

func (c *countingReader) Read(b []byte) (int, error) { c.reads++; return c.Reader.Read(b) }

func TestFrameReaderReadsOncePerFrame(t *testing.T) {
	const frames = 10
	source := &countingReader{Reader: bytes.NewReader(bytes.Repeat([]byte{0, 3, 'a', 'b', 'c'}, frames))}
	r := NewFrameReader(source, 2)
	buf := make([]byte, r.BufferSize(3))
	for range frames {
		if head, err := r.Header(); err != nil || head[1] != 3 {
			t.Fatalf("header = %v, %v", head, err)
		}
		if err := r.Payload(buf, 3); err != nil || string(buf[:3]) != "abc" {
			t.Fatalf("payload = %q, %v", buf[:3], err)
		}
	}
	if source.reads != frames+1 {
		t.Fatalf("reads = %d, want %d", source.reads, frames+1)
	}
	if _, err := r.Header(); err != io.EOF {
		t.Fatalf("end of stream = %v", err)
	}
}

func TestFrameReaderReportsTruncation(t *testing.T) {
	for _, wire := range []string{"\x00", "\x00\x03", "\x00\x03ab", "\x00\x03abc\x00"} {
		r := NewFrameReader(bytes.NewReader([]byte(wire)), 2)
		var err error
		for err == nil {
			if _, err = r.Header(); err == nil {
				err = r.Payload(make([]byte, r.BufferSize(3)), 3)
			}
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%q: %v", wire, err)
		}
	}
}
