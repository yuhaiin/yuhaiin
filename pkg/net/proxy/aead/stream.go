package aead

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/Asutorufa/yuhaiin/pkg/net/nat"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

type streamConn struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (c *streamConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *streamConn) Write(b []byte) (int, error) { return c.w.Write(b) }

// NewConn wraps a stream-oriented net.Conn with cipher.
func NewConn(c net.Conn, rnonce, wnonce []byte, rciph, wciph cipher.AEAD) net.Conn {
	return &streamConn{
		Conn: c,
		r:    NewReader(c, rnonce, rciph, nat.MaxSegmentSize),
		w:    NewWriter(c, wnonce, wciph, nat.MaxSegmentSize),
	}
}

type writer struct {
	io.Writer
	aead           cipher.AEAD
	nonce          []byte
	maxPayloadSize int

	mu sync.Mutex
}

// NewWriter wraps an io.Writer with AEAD encryption.

func NewWriter(w io.Writer, nonce []byte, aead cipher.AEAD, maxPayloadSize int) *writer {
	return &writer{
		Writer:         w,
		aead:           aead,
		nonce:          nonce,
		maxPayloadSize: maxPayloadSize,
	}
}

func (w *writer) Write(p []byte) (n int, err error) {
	if len(p) == 0 {
		return
	}

	buf := pool.GetBytes(2 + w.aead.Overhead() + min(len(p), w.maxPayloadSize) + w.aead.Overhead())
	defer pool.PutBytes(buf)

	for pLen := len(p); pLen > 0; {
		var data []byte
		if pLen > w.maxPayloadSize {
			data = p[:w.maxPayloadSize]
			p = p[w.maxPayloadSize:]
			pLen -= w.maxPayloadSize
		} else {
			data = p
			pLen = 0
		}
		binary.BigEndian.PutUint16(buf[:2], uint16(len(data)))
		w.mu.Lock()
		w.aead.Seal(buf[:0], w.nonce, buf[:2], nil)
		increment(w.nonce)
		offset := w.aead.Overhead() + 2
		packet := w.aead.Seal(buf[offset:offset], w.nonce, data, nil)
		increment(w.nonce)
		_, err = w.Writer.Write(buf[:offset+len(packet)])
		w.mu.Unlock()
		if err != nil {
			return
		}
		n += len(data)
	}

	return
}

type reader struct {
	cipher.AEAD
	frames         FrameReader
	nonce          []byte
	maxPayloadSize int

	// buf is pooled. It exists only while leftover holds a part of it.
	buf      []byte
	leftover []byte

	mu sync.Mutex
}

func NewReader(r io.Reader, nonce []byte, aead cipher.AEAD, maxPayloadSize int) *reader {
	return &reader{
		frames:         NewFrameReader(r, 2+aead.Overhead()),
		AEAD:           aead,
		maxPayloadSize: maxPayloadSize,
		nonce:          nonce,
	}
}

// header reads and decrypts the payload size of the next record.
func (r *reader) header() (int, error) {
	buf, err := r.frames.Header()
	if err != nil {
		return 0, err
	}
	_, err = r.Open(buf[:0], r.nonce, buf, nil)
	increment(r.nonce)
	if err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(buf[:2]))
	if size > r.maxPayloadSize {
		return 0, fmt.Errorf("aead: payload size %d exceeds %d", size, r.maxPayloadSize)
	}
	return size, nil
}

// payload reads the payload of a record into buf and decrypts it in place.
func (r *reader) payload(buf []byte, size int) error {
	sealed := size + r.Overhead()
	if err := r.frames.Payload(buf, sealed); err != nil {
		return err
	}
	_, err := r.Open(buf[:0], r.nonce, buf[:sealed], nil)
	increment(r.nonce)
	return err
}

// Read reads from the embedded io.Reader, decrypts and writes to b.
func (r *reader) Read(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// copy decrypted bytes (if any) from previous record first
	if len(r.leftover) > 0 {
		return r.readLeftover(b), nil
	}

	size, err := r.header()
	if err != nil {
		return 0, err
	}

	want := r.frames.BufferSize(size + r.Overhead())
	if len(b) >= want {
		// The rest of b may be used as scratch space, so nothing is copied.
		if err := r.payload(b, size); err != nil {
			return 0, err
		}
		return size, nil
	}

	buf := pool.GetBytes(want)
	if err := r.payload(buf, size); err != nil {
		pool.PutBytes(buf)
		return 0, err
	}
	r.buf, r.leftover = buf, buf[:size]
	return r.readLeftover(b), nil
}

func (r *reader) readLeftover(b []byte) int {
	n := copy(b, r.leftover)
	r.leftover = r.leftover[n:]
	if len(r.leftover) == 0 {
		pool.PutBytes(r.buf)
		r.buf, r.leftover = nil, nil
	}
	return n
}

// increment little-endian encoded unsigned integer b. Wrap around on overflow.
func increment(b []byte) {
	for i := range b {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}

func decrement(b []byte) {
	for i := range b {
		if b[i] == 0 {
			b[i]--
		} else {
			b[i]--
			return
		}
	}
}
