package yuubinsya

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/register"

	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/nat"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxyauth"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

type server struct {
	netapi.EmptyInterface
	listener     netapi.Listener
	handler      netapi.Handler
	ctx          context.Context
	cancel       context.CancelFunc
	authenticate proxyauth.Verifier
	hash         []byte

	coalesce bool
}

type ServerConfig struct {
	Authenticate proxyauth.Verifier `json:"-"`
	Password     string             `json:"password,omitzero"`
	UDPCoalesce  bool               `json:"udp_coalesce,omitzero"`
}

func init() {
	register.RegisterServer(contractinbound.ProtocolYuubinsya, func(c contractinbound.YuubinsyaProtocol, lis netapi.Listener, s register.Server) (netapi.Accepter, error) {
		return NewServer(ServerConfig{Authenticate: s.Verify("yuubinsya"), Password: c.Password, UDPCoalesce: c.UDPCoalesce}, lis, s.Handler)
	})
}

func NewServer(config ServerConfig, ii netapi.Listener, handler netapi.Handler) (netapi.Accepter, error) {
	hash := Salt([]byte(config.Password))
	if config.Authenticate != nil && config.Password == "" {
		hash = nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &server{
		authenticate: config.Authenticate,
		listener:     ii,
		hash:         hash,
		coalesce:     config.UDPCoalesce,
		handler:      handler,
		ctx:          ctx,
		cancel:       cancel,
	}

	go log.IfErr("yuubinsya udp server", s.startUDP, errors.ErrUnsupported)
	go log.IfErr("yuubinsya tcp server", s.startTCP, net.ErrClosed)

	return s, nil
}

func (y *server) startUDP() error {
	packet, err := y.listener.Packet(y.ctx)
	if err != nil {
		return err
	}
	defer packet.Close()

	return (&UDPServer{
		PacketConn:   packet,
		Handler:      y.handler.HandlePacket,
		Password:     y.hash,
		Authenticate: y.authenticate,
	}).Serve()
}

func (y *server) startTCP() (err error) {
	log.Info("new yuubinsya server", "host", y.listener.Addr())

	tl := netapi.NewErrCountListener(y.listener, 10)

	for {
		conn, err := tl.Accept()
		if err != nil {
			return err
		}

		go func() {
			defer conn.Close()
			if err := y.handle(conn); err != nil && !errors.Is(err, io.EOF) {
				// [syscall.ETIMEDOUT] connection timed out
				// UNIX® Network Programming book by Richard Stevens says the following..
				// If the client TCP receives no response to its SYN segment, ETIMEDOUT is returned.
				// 4.4BSD, for example, sends one SYN when connect is called, another 6 seconds later,
				// and another 24 seconds later (p. 828 of TCPv2).
				// If no response is received after a total of 75 seconds, the error is returned.
				//
				// maybe blow
				//
				// ETIMEDOUT is almost certainly a response to a previous send().
				// send() is asynchronous. If it doesn't return -1,
				// all that means is that data was transferred into the local socket send buffer.
				// It is sent, or not sent, asynchronously,
				// and if there was an error in that process it can only be delivered
				// via the next system call: in this case, recv().
				log.Error("yuubinsya tcp handle failed", "err", err)
			}
		}()
	}
}

func (y *server) handle(conn net.Conn) error {
	c := pool.NewBufioConnSize(conn, configuration.UDPBufferSize.Load())

	_ = conn.SetReadDeadline(time.Now().Add(time.Second * 16))
	header, err := DecodeHeaderWithAuth(y.hash, c, y.authenticate)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		return fmt.Errorf("parse header failed: %w", err)
	}

	handler := netapi.WithIdentityHandler(y.handler, header.Identity)
	if header.Identity != nil {
		stop := context.AfterFunc(header.Identity.Context, func() { _ = conn.Close() })
		defer stop()
	}
	switch header.Protocol.Network() {
	case TCP:
		handler.HandleStream(&netapi.StreamMeta{
			Source:      c.RemoteAddr(),
			Destination: header.Addr,
			Inbound:     c.LocalAddr(),
			Src:         c,
			Address:     header.Addr,
		})

		return nil

	case UDP, UDPWithMigrateID:
		if header.Protocol.Network() == UDPWithMigrateID {
			if header.MigrateID == 0 {
				header.MigrateID = nat.GenerateID(c.RemoteAddr())
			}

			_ = c.SetWriteDeadline(time.Now().Add(time.Second * 16))
			err = pool.BinaryWriteUint64(c, binary.BigEndian, header.MigrateID)
			_ = c.SetWriteDeadline(time.Time{})
			if err != nil {
				return fmt.Errorf("write migrate id failed: %w", err)
			}
		}

		pc := newPacketConn(c, header.Password, y.coalesce)
		defer pc.Close()

		log.Debug("new udp connect", "from", c.RemoteAddr(), "migrate id", header.MigrateID)

		buf := pool.GetBytes(configuration.UDPBufferSize.Load())
		defer pool.PutBytes(buf)

		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) || netapi.IsConnectionTimedout(err) {
					return nil
				}

				return fmt.Errorf("read udp request failed: %w", err)
			}

			dst, err := netapi.ParseSysAddr(addr)
			if err != nil {
				continue
			}

			handler.HandlePacket(netapi.NewPacket(
				c.RemoteAddr(),
				dst,
				pool.Clone(buf[:n]),
				pc,
				netapi.WithMigrateID(header.MigrateID),
			))
		}

	case Ping:
		handler.HandlePing(&netapi.PingMeta{
			Source:      c.RemoteAddr(),
			Destination: header.Addr,
			WriteBack: func(id uint64, err error) error {
				var b [8]byte
				if err != nil {
					b = [8]byte{255, 255, 255, 255, 255, 255, 255, 255}
				} else {
					binary.BigEndian.PutUint64(b[:], id)
				}
				_, err = c.Write(b[:])
				return err
			},
		})

		for conn.SetReadDeadline(time.Now().Add(time.Second*30)) == nil {
			var b [8]byte
			_, err := conn.Read(b[:])
			if err != nil {
				break
			}

			handler.HandlePing(&netapi.PingMeta{
				Source:      c.RemoteAddr(),
				Destination: header.Addr,
				WriteBack: func(id uint64, err error) error {
					var b [8]byte
					if err != nil {
						b = [8]byte{255, 255, 255, 255, 255, 255, 255, 255}
					} else {
						binary.BigEndian.PutUint64(b[:], id)
					}
					_, err = c.Write(b[:])
					return err
				},
			})
		}

		return nil

	default:
		return fmt.Errorf("unknown protocol: %d", header.Protocol)
	}
}

func (y *server) Close() error {
	y.cancel()
	if y.listener == nil {
		return nil
	}
	return y.listener.Close()
}
