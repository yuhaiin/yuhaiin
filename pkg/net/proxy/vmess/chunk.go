package vmess

import (
	"encoding/binary"
	"io"
)

type connWriter struct {
	io.Writer
}

func (c *connWriter) Close() error { return nil }

const (
	lenSize      = 2
	maxChunkSize = 1 << 14 // 16384, including the authentication tag
)

type chunkedWriter struct {
	io.Writer
	buf [lenSize + maxChunkSize]byte
}

// ChunkedWriter returns a chunked writer
func ChunkedWriter(w io.Writer) io.WriteCloser { return &chunkedWriter{Writer: w} }

func (w *chunkedWriter) Close() error { return nil }

func (w *chunkedWriter) Write(b []byte) (n int, err error) {
	for len(b) > 0 {
		size := copy(w.buf[lenSize:], b)
		binary.BigEndian.PutUint16(w.buf[:lenSize], uint16(size))
		if _, err = w.Writer.Write(w.buf[:lenSize+size]); err != nil {
			return n, err
		}
		n += size
		b = b[size:]
	}
	return n, nil
}

type chunkedReader struct {
	io.Reader
	leftBytes int
}

// ChunkedReader returns a chunked reader
func ChunkedReader(r io.Reader) io.ReadCloser { return &chunkedReader{Reader: r} }
func (r *chunkedReader) Close() error         { return nil }
func (r *chunkedReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if r.leftBytes <= 0 {
		// get length
		var head [lenSize]byte
		if _, err := io.ReadFull(r.Reader, head[:]); err != nil {
			return 0, err
		}
		r.leftBytes = int(binary.BigEndian.Uint16(head[:]))

		// if length == 0, then this is the end
		if r.leftBytes == 0 {
			return 0, io.EOF
		}
	}

	// Do not read into the header of the next chunk.
	n, err := r.Reader.Read(b[:min(len(b), r.leftBytes)])
	r.leftBytes -= n
	return n, err
}
