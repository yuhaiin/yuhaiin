package socks4a

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"unsafe"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/register"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

const (
	CommandConnect byte = 0x01
	CommandBind    byte = 0x02
)

type Server struct {
	netapi.EmptyInterface
	lis net.Listener

	handler    netapi.Handler
	usernameID string
}

type ServerConfig = contractinbound.Socks4AProtocol

func init() {
	register.RegisterServer(contractinbound.ProtocolSocks4A, func(c contractinbound.Socks4AProtocol, lis netapi.Listener, s register.Server) (netapi.Accepter, error) {
		return NewServer(c, lis, s.Handler)
	})
}

func (s *Server) Handle(conn net.Conn) error {
	addr, err := s.Handshake(conn)
	if err != nil {
		_, _ = conn.Write([]byte{0, 91, 0, 0, 0, 0, 0, 0})
		return fmt.Errorf("handshake failed: %w", err)
	}

	s.handler.HandleStream(&netapi.StreamMeta{
		Source:      conn.RemoteAddr(),
		Destination: addr,
		Inbound:     conn.LocalAddr(),
		Src:         conn,
		Address:     addr,
	})
	return nil
}

func (s *Server) Handshake(conn net.Conn) (netapi.Address, error) {
	buf := pool.GetBytes(8)
	defer pool.PutBytes(buf)

	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}

	if buf[0] != 0x04 {
		return nil, fmt.Errorf("unknown socks version: %d", buf[0])
	}

	if buf[1] != CommandConnect {
		return nil, fmt.Errorf("unsupported command: %d", buf[1])
	}

	port := binary.BigEndian.Uint16(buf[2:4])
	dstAddr := buf[4:8]
	userId, err := readData(conn)
	if err != nil {
		return nil, err
	}

	if s.usernameID != "" &&
		subtle.ConstantTimeCompare(userId, unsafe.Slice(unsafe.StringData(s.usernameID), len(s.usernameID))) != 1 {
		return nil, fmt.Errorf("username not match")
	}

	var target netapi.Address
	if dstAddr[0] == 0 && dstAddr[1] == 0 && dstAddr[2] == 0 && dstAddr[3] != 0 {
		host, err := readData(conn)
		if err != nil {
			return nil, err
		}
		target, err = netapi.ParseAddressPort("tcp", string(host), port)
		if err != nil {
			return nil, err
		}
	} else {
		target = netapi.ParseIPAddr("tcp", dstAddr, port)
	}

	_, _ = conn.Write([]byte{0, 90})
	_, _ = conn.Write(buf[2:8])
	return target, nil
}

func readData(conn net.Conn) ([]byte, error) {
	var data []byte

	buf := make([]byte, 1)

	for {
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, err
		}

		if buf[0] == 0 {
			break
		}

		data = append(data, buf[0])
	}

	return data, nil
}

func (s *Server) Close() error {
	if s.lis != nil {
		return s.lis.Close()
	}

	return nil
}

func (s *Server) Server() {
	defer s.Close()
	sl := netapi.NewErrCountListener(s.lis, 10)
	for {
		conn, err := sl.Accept()
		if err != nil {
			log.Error("socks5 accept failed", "err", err)

			if ne, ok := err.(net.Error); ok && ne.Temporary() { //nolint:staticcheck // Preserve listener retry semantics.
				continue
			}
			return
		}

		go func() {
			if err := s.Handle(conn); err != nil {
				log.Error("socks4a server handle", "msg", err)
			}
		}()

	}
}

func (s *Server) AcceptPacket() (*netapi.Packet, error) {
	return nil, io.EOF
}

func NewServer(o ServerConfig, ii netapi.Listener, handler netapi.Handler) (netapi.Accepter, error) {
	s := &Server{
		usernameID: o.Username,
		lis:        ii,
		handler:    handler,
	}

	go s.Server()

	return s, nil
}
