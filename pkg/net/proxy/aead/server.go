package aead

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/register"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type Server struct {
	netapi.Listener
	crypto *encryptedHandshaker
}

func init() {
	register.RegisterTransport(contractinbound.TransportAEAD, func(c contractinbound.AEADTransport, lis netapi.Listener) (netapi.Listener, error) {
		return NewServer(Config(c), lis)
	})
}

func NewServer(cfg Config, ii netapi.Listener) (netapi.Listener, error) {
	crypto := NewHandshaker(true, []byte(cfg.Password), cryptoMethod(cfg.CryptoMethod))

	return &Server{
		crypto:   crypto,
		Listener: ii,
	}, nil
}

func (s *Server) Accept() (net.Conn, error) {
	conn, err := s.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return s.Handshake(conn), nil
}

func (s *Server) Packet(ctx context.Context) (net.PacketConn, error) {
	lis, err := s.Listener.Packet(ctx)
	if err != nil {
		return nil, err
	}

	aead, err := newAead(s.crypto.aead, s.crypto.passwordHash)
	if err != nil {
		return nil, err
	}

	return NewAuthPacketConn(lis, aead), nil
}

func (s *Server) Handshake(c net.Conn) net.Conn {
	return &serverConn{
		Conn:              c,
		crypto:            s.crypto,
		handshakeComplete: atomic.Bool{},
	}
}

type serverConn struct {
	net.Conn

	crypto            *encryptedHandshaker
	handshakeComplete atomic.Bool
	mu                sync.Mutex
	handshakeErr      error
}

func (s *serverConn) handshake() error {
	if s.handshakeComplete.Load() {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.handshakeComplete.Load() {
		return nil
	}
	// A failed handshake is final: s.Conn is still the unauthenticated
	// connection and must not carry data.
	if s.handshakeErr != nil {
		return s.handshakeErr
	}

	conn, err := s.crypto.Handshake(s.Conn)
	if err != nil {
		s.handshakeErr = err
		return err
	}
	s.Conn = conn
	s.handshakeComplete.Store(true)
	return nil
}

func (s *serverConn) Read(b []byte) (int, error) {
	if err := s.handshake(); err != nil {
		return 0, err
	}
	return s.Conn.Read(b)
}

func (s *serverConn) Write(b []byte) (int, error) {
	if err := s.handshake(); err != nil {
		return 0, err
	}
	return s.Conn.Write(b)
}
