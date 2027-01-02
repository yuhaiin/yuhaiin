package aead

import (
	"errors"
	"io"
)

// FrameReader reads frames that consist of a fixed-size header and a payload.
//
// While reading a payload it also accepts the header of the next frame, so a
// continuous stream needs one read per frame instead of two. It holds nothing
// but header bytes between frames, and therefore no buffer while idle.
type FrameReader struct {
	r    io.Reader
	head [64]byte
	size int // of a header
	have int // bytes of the next header in head
}

func NewFrameReader(r io.Reader, headerSize int) FrameReader {
	if headerSize > len(FrameReader{}.head) {
		panic("aead: frame header too large")
	}
	return FrameReader{r: r, size: headerSize}
}

// BufferSize is the buffer size that Payload wants for n bytes.
func (f *FrameReader) BufferSize(n int) int { return n + f.size }

// Header returns the next header. It is valid until the next call of a method.
// The error is io.EOF only if the stream ended between two frames.
func (f *FrameReader) Header() ([]byte, error) {
	for f.have < f.size {
		n, err := f.r.Read(f.head[f.have:f.size])
		f.have += n
		if err != nil && f.have < f.size {
			if f.have > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	f.have = 0
	return f.head[:f.size], nil
}

// Payload reads the n payload bytes that follow the header into buf, which has
// BufferSize(n) bytes. The rest of buf is scratch space.
func (f *FrameReader) Payload(buf []byte, n int) error {
	got, err := io.ReadAtLeast(f.r, buf[:n+f.size], n)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	f.have = copy(f.head[:], buf[n:got])
	return nil
}
