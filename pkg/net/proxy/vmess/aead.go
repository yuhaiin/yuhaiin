package vmess

import (
	"crypto/cipher"
	"encoding/binary"
	"io"

	yaead "github.com/Asutorufa/yuhaiin/pkg/net/proxy/aead"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

var _ io.WriteCloser = &aeadWriter{}

type aeadWriter struct {
	io.Writer
	cipher.AEAD
	nonce []byte
	iv    []byte
	count uint16
	buf   [lenSize + maxChunkSize]byte
}

// AEADWriter returns a aead writer
func AEADWriter(w io.Writer, aead cipher.AEAD, iv []byte) io.WriteCloser {
	return &aeadWriter{
		Writer: w,
		AEAD:   aead,
		nonce:  make([]byte, aead.NonceSize()),
		count:  0,
		iv:     iv,
	}
}

func (w *aeadWriter) Close() error { return nil }

func (w *aeadWriter) Write(b []byte) (n int, err error) {
	for len(b) > 0 {
		chunk := b[:min(len(b), maxChunkSize-w.Overhead())]

		binary.BigEndian.PutUint16(w.buf[:lenSize], uint16(len(chunk)+w.Overhead()))
		binary.BigEndian.PutUint16(w.nonce[:2], w.count)
		copy(w.nonce[2:], w.iv[2:12])

		sealed := w.Seal(w.buf[lenSize:lenSize], w.nonce[:w.NonceSize()], chunk, nil)
		w.count++

		if _, err = w.Writer.Write(w.buf[:lenSize+len(sealed)]); err != nil {
			return n, err
		}
		n += len(chunk)
		b = b[len(chunk):]
	}
	return n, nil
}

var _ io.ReadCloser = &aeadReader{}

type aeadReader struct {
	cipher.AEAD
	frames yaead.FrameReader
	nonce  []byte
	iv     []byte
	count  uint16

	// buf is pooled. It exists only while leftover holds a part of it.
	buf      []byte
	leftover []byte
}

// AEADReader returns a aead reader
func AEADReader(r io.Reader, aead cipher.AEAD, iv []byte) io.ReadCloser {
	return &aeadReader{
		frames: yaead.NewFrameReader(r, lenSize),
		AEAD:   aead,
		nonce:  make([]byte, aead.NonceSize()),
		iv:     iv,
	}
}

func (r *aeadReader) Close() error { return nil }

func (r *aeadReader) Read(b []byte) (int, error) {
	if len(r.leftover) > 0 {
		return r.readLeftover(b), nil
	}
	if len(b) == 0 {
		return 0, nil
	}

	head, err := r.frames.Header()
	if err != nil {
		return 0, err
	}
	// The stream ends with an empty chunk.
	sealed := int(binary.BigEndian.Uint16(head))
	if sealed == 0 {
		return 0, io.EOF
	}

	want := r.frames.BufferSize(sealed)
	if len(b) >= want {
		// The rest of b may be used as scratch space, so nothing is copied.
		return r.payload(b, sealed)
	}

	buf := pool.GetBytes(want)
	n, err := r.payload(buf, sealed)
	if err != nil {
		pool.PutBytes(buf)
		return 0, err
	}
	r.buf, r.leftover = buf, buf[:n]
	return r.readLeftover(b), nil
}

// payload reads a chunk into buf and decrypts it in place.
func (r *aeadReader) payload(buf []byte, sealed int) (int, error) {
	if err := r.frames.Payload(buf, sealed); err != nil {
		return 0, err
	}
	binary.BigEndian.PutUint16(r.nonce[:2], r.count)
	copy(r.nonce[2:], r.iv[2:12])
	plain, err := r.Open(buf[:0], r.nonce, buf[:sealed], nil)
	r.count++
	if err != nil {
		return 0, err
	}
	if len(plain) == 0 {
		return 0, io.EOF
	}
	return len(plain), nil
}

func (r *aeadReader) readLeftover(b []byte) int {
	n := copy(b, r.leftover)
	r.leftover = r.leftover[n:]
	if len(r.leftover) == 0 {
		pool.PutBytes(r.buf)
		r.buf, r.leftover = nil, nil
	}
	return n
}
