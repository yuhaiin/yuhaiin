package vless

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

type Conn struct {
	net.Conn
	dst      netapi.Address
	id       uuid.UUID
	received bool
	udp      bool

	remain int
}

func (vc *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	if vc.remain > 0 {
		length := min(len(b), vc.remain)
		n, err := vc.Read(b[:length])
		vc.remain -= n
		return n, vc.dst, err
	}

	// Read through vc: the response header precedes the first packet.
	var head [2]byte
	if _, err := io.ReadFull(vc, head[:]); err != nil {
		return 0, nil, fmt.Errorf("read length failed: %w", err)
	}

	total := int(binary.BigEndian.Uint16(head[:]))
	length := min(len(b), total)

	if n, err := io.ReadFull(vc, b[:length]); err != nil {
		return n, vc.dst, fmt.Errorf("read packet error: %w", err)
	}

	vc.remain = total - length
	return length, vc.dst, nil
}

func (vc *Conn) WriteTo(b []byte, target net.Addr) (int, error) {
	buf := pool.NewBufferSize(2 + len(b))
	defer buf.Reset()

	_ = pool.BinaryWriteUint16(buf, binary.BigEndian, uint16(len(b)))
	_, _ = buf.Write(b)

	_, err := vc.Write(buf.Bytes())
	return len(b), err
}

func (vc *Conn) Read(b []byte) (int, error) {
	if vc.received {
		return vc.Conn.Read(b)
	}

	if err := vc.recvResponse(); err != nil {
		return 0, err
	}
	vc.received = true
	return vc.Conn.Read(b)
}

func (vc *Conn) sendRequest() error {
	buf := pool.NewBufferSize(2048)
	defer buf.Reset()

	_ = buf.WriteByte(Version) // protocol version
	_, _ = buf.Write(vc.id[:]) // 16 bytes of uuid
	_ = buf.WriteByte(0)       // addon data length. 0 means no addon data

	// Command
	if vc.udp {
		_ = buf.WriteByte(CommandUDP)
	} else {
		_ = buf.WriteByte(CommandTCP)
	}

	// Port AddrType Addr
	_ = pool.BinaryWriteUint16(buf, binary.BigEndian, vc.dst.Port())

	if vc.dst.IsFqdn() {
		_ = buf.WriteByte(AtypDomainName)
		_ = buf.WriteByte(byte(len(vc.dst.Hostname())))
		_, _ = buf.WriteString(vc.dst.Hostname())
	} else {
		addrPort := vc.dst.(netapi.IPAddress).AddrPort()

		if addrPort.Addr().Is6() {
			_ = buf.WriteByte(AtypIPv6)
		} else {
			_ = buf.WriteByte(AtypIPv4)
		}

		_, _ = buf.Write(addrPort.Addr().AsSlice())
	}

	_, err := vc.Write(buf.Bytes())
	return err
}

func (vc *Conn) recvResponse() error {
	var buf [2]byte
	if _, err := io.ReadFull(vc.Conn, buf[:]); err != nil {
		return err
	}

	if buf[0] != Version {
		return errors.New("unexpected response version")
	}

	length := int64(buf[1])
	if length > 0 { // addon data length > 0
		_, _ = io.CopyN(io.Discard, vc.Conn, length) // just discard
	}

	return nil
}

// newConn return a Conn instance
func newConn(conn net.Conn, client *Client, udp bool, dst netapi.Address) (*Conn, error) {
	c := &Conn{
		Conn: conn,
		id:   client.uuid,
		dst:  dst,
		udp:  udp,
	}

	if err := c.sendRequest(); err != nil {
		return nil, err
	}
	return c, nil
}
