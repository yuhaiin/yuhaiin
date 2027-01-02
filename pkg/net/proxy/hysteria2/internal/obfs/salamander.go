// Package obfs implements the Hysteria 2 Salamander packet obfuscation.
package obfs

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"net"
	"sync"
	"syscall"

	"golang.org/x/crypto/blake2b"
)

const saltSize = 8

// WrapPacketConnSalamander implements [salt:8][payload XOR BLAKE2b(PSK||salt)].
// This is obfuscation, not authenticated encryption.
func WrapPacketConnSalamander(conn net.PacketConn, password []byte) (net.PacketConn, error) {
	if len(password) < 4 {
		return nil, fmt.Errorf("hysteria2: salamander password too short")
	}
	c := &connWrapper{PacketConn: conn, password: bytes.Clone(password), readBuf: make([]byte, 65535+saltSize), writeBuf: make([]byte, 2048)}
	if udp, ok := conn.(udpLike); ok {
		return &udpWrapper{connWrapper: c, udpLike: udp}, nil
	}
	return c, nil
}

type connWrapper struct {
	net.PacketConn
	readMu, writeMu sync.Mutex
	password        []byte
	readBuf         []byte
	writeBuf        []byte
}

// xor applies the key stream of salt, a repeated BLAKE2b(PSK||salt), to src.
// Both directions call it concurrently. dst and src must not overlap.
func (c *connWrapper) xor(dst, src, salt []byte) {
	var inputBuf [128]byte // longer passwords are allocated
	input := append(append(inputBuf[:0], c.password...), salt...)
	key := blake2b.Sum256(input)
	// Repeat the key so that XORBytes works on long runs.
	var stream [8 * len(key)]byte
	for i := 0; i < len(stream); i += len(key) {
		copy(stream[i:], key[:])
	}
	for len(src) > 0 {
		n := subtle.XORBytes(dst, src, stream[:])
		dst, src = dst[n:], src[n:]
	}
}

func (c *connWrapper) ReadFrom(dst []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		n, addr, err := c.PacketConn.ReadFrom(c.readBuf)
		if err != nil {
			return 0, addr, err
		}
		if n <= saltSize || n-saltSize > len(dst) {
			continue
		}
		c.xor(dst, c.readBuf[saltSize:n], c.readBuf[:saltSize])
		return n - saltSize, addr, nil
	}
}

func (c *connWrapper) WriteTo(src []byte, addr net.Addr) (int, error) {
	if len(src) == 0 || len(src) > 65535-saltSize {
		return 0, fmt.Errorf("hysteria2: oversized salamander packet")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if cap(c.writeBuf) < len(src)+saltSize {
		c.writeBuf = make([]byte, len(src)+saltSize)
	}
	out := c.writeBuf[:len(src)+saltSize]
	if _, err := rand.Read(out[:saltSize]); err != nil {
		return 0, err
	}
	c.xor(out[saltSize:], src, out[:saltSize])
	n, err := c.PacketConn.WriteTo(out, addr)
	if err != nil {
		return 0, err
	}
	if n != len(out) {
		return 0, fmt.Errorf("hysteria2: short salamander packet write")
	}
	return len(src), nil
}

type udpLike interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type udpWrapper struct {
	*connWrapper
	udpLike udpLike
}

func (c *udpWrapper) SyscallConn() (syscall.RawConn, error) { return c.udpLike.SyscallConn() }
func (c *udpWrapper) SetReadBuffer(n int) error             { return c.udpLike.SetReadBuffer(n) }
func (c *udpWrapper) SetWriteBuffer(n int) error            { return c.udpLike.SetWriteBuffer(n) }

var _ net.PacketConn = (*connWrapper)(nil)
