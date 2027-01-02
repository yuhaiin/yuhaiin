// Package sstp is the public entry point for Microsoft's Secure Socket Tunneling
// Protocol (SSTP): TLS/TCP + HTTP CONNECT + PPP (MS-CHAPv2) + crypto binding.
package sstp

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/mschap"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/sstp/wire"
	ppp "github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/ppp"
	client "github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/session"
)

// Config holds the parameters for a single SSTP tunnel.
type Config struct {
	DialContext func(context.Context, string, string) (net.Conn, error)
	Server      string
	Port        int
	Username    string
	Password    string
	// Device exchanges inner packets with the tunnel. The session closes it.
	Device io.ReadWriteCloser
	// SkipVerify disables TLS certificate verification. It is safe for SSTP:
	// MS-CHAPv2 mutually authenticates the peers (the client checks the server's
	// authenticator response), so a server that cannot prove it knows the password
	// cannot complete the handshake even without a trusted certificate. Needed for
	// the self-signed certificates most SSTP servers ship with.
	SkipVerify bool
}

func (c *Config) validate() error {
	if c.Server == "" {
		return fmt.Errorf("sstp: server is required")
	}
	if c.Username == "" || c.Password == "" {
		return fmt.Errorf("sstp: username and password are required")
	}
	return nil
}

// Dial performs the full SSTP handshake and starts the data path. It returns a running Session and the Result the caller must apply.
func Dial(ctx context.Context, cfg Config) (client.Session, client.Result, error) {
	if err := cfg.validate(); err != nil {
		return nil, client.Result{}, err
	}
	addr := net.JoinHostPort(cfg.Server, strconv.Itoa(cfg.Port))

	tlsCfg := &tls.Config{
		ServerName:         cfg.Server,
		InsecureSkipVerify: cfg.SkipVerify, //nolint:gosec // opt-in; MS-CHAPv2 mutually authenticates the peers.
	}

	tlsConn, err := dialTLS(ctx, addr, tlsCfg, cfg.DialContext)
	if err != nil {
		return nil, client.Result{}, fmt.Errorf("sstp: TLS dial: %w", err)
	}

	if err := sstpHandshake(tlsConn, cfg.Server); err != nil {
		tlsConn.Close()
		return nil, client.Result{}, fmt.Errorf("sstp: HTTP handshake: %w", err)
	}

	if err := sendCallConnectRequest(tlsConn); err != nil {
		tlsConn.Close()
		return nil, client.Result{}, fmt.Errorf("sstp: CallConnectRequest: %w", err)
	}

	serverNonce, err := readCallConnectAck(tlsConn)
	if err != nil {
		tlsConn.Close()
		return nil, client.Result{}, fmt.Errorf("sstp: CallConnectAck: %w", err)
	}

	s := &session{
		tlsConn:     tlsConn,
		cfg:         cfg,
		serverNonce: serverNonce,
		done:        make(chan struct{}),
		ipReady:     make(chan struct{}),
	}
	s.ppp = ppp.New(cfg.Username, cfg.Password, s, s)
	s.ppp.Start()

	go s.readLoop()

	select {
	case <-s.ipReady:
	case <-ctx.Done():
		s.Close()
		return nil, client.Result{}, ctx.Err()
	case <-s.done:
		s.Close()
		// closeErr carries whatever ended the session before IPCP came up. An
		// MS-CHAPv2 refusal is in there, and it is the one the caller must be
		// able to tell apart -- SSTP servers are Windows RRAS and SoftEther,
		// both of which count failed logins.
		return nil, client.Result{}, client.WrapAuth(fmt.Errorf("sstp: %w", s.err()), ppp.ErrAuth)
	}

	go s.outboundLoop()

	log.Info("sstp tunnel is up", "address", s.assignedIP, "peer", s.peerIP)

	res := client.Result{
		AssignedIP: s.assignedIP,
		Netmask:    net.IPv4(255, 255, 255, 255),
		DNS:        s.dns,
		MTU:        client.DefaultTunnelMTU,
	}
	return s, res, nil
}

func dialTLS(ctx context.Context, addr string, tlsCfg *tls.Config, dial func(context.Context, string, string) (net.Conn, error)) (*tls.Conn, error) {
	if dial != nil {
		raw, err := dial(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, tlsCfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
	d := tls.Dialer{Config: tlsCfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return conn.(*tls.Conn), nil
}

type session struct {
	tlsConn     *tls.Conn
	ppp         *ppp.Session
	cfg         Config
	serverNonce []byte

	// writeMu serializes writes to tlsConn: a TLS connection tolerates one
	// concurrent reader and writer, but the read loop (echo replies, the crypto
	// binding, PPP control) and the outbound loop (data packets) are two writers.
	writeMu sync.Mutex

	mu     sync.Mutex
	closed bool

	closeOnce sync.Once
	closeErr  error
	done      chan struct{}

	assignedIP net.IP
	peerIP     net.IP
	dns        []net.IP
	ipReady    chan struct{}
}

// writePacket sends one already-framed SSTP packet, serialized against the other
// writer and bounded by a write deadline.
func (s *session) writePacket(pkt []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.tlsConn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := s.tlsConn.Write(pkt)
	return err
}

func (s *session) SendPPP(frame []byte) error {
	pkt, err := wire.EncodeData(frame)
	if err != nil {
		return err
	}
	return s.writePacket(pkt)
}

func (s *session) Authenticated(ntResponse [mschap.NTResponseLen]byte) {
	hlak := mschap.ClientHLAK(s.cfg.Password, ntResponse)

	state := s.tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		log.Warn("sstp server sent no certificate for the crypto binding")
		return
	}
	serverCertDER := state.PeerCertificates[0].Raw

	pkt, err := buildCallConnected(s.serverNonce, serverCertDER, hlak)
	if err != nil {
		log.Warn("sstp crypto binding was not built", "err", err)
		return
	}
	if err := s.writePacket(pkt); err != nil {
		log.Warn("sstp crypto binding was not sent", "err", err)
		return
	}
}

func (s *session) NetworkUp(cfg ppp.IPConfig) {
	s.assignedIP = cfg.LocalIP
	s.peerIP = cfg.PeerIP
	s.dns = cfg.DNS
	close(s.ipReady)
}

func (s *session) Closed(err error) { s.fail(err) }

// fail records the first close cause and tears the session down. Only the first
// caller's error is kept, so the true failure (e.g. an auth error) is not
// clobbered by the "use of closed connection" the read loop then observes.
func (s *session) fail(err error) {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.closeErr = err
	}
	s.mu.Unlock()
	s.Close()
}

func (s *session) readLoop() {
	for {
		control, body, err := wire.ReadPacket(s.tlsConn)
		if err != nil {
			s.fail(fmt.Errorf("read: %w", err))
			return
		}
		if control {
			msg, err := wire.ParseControl(body)
			if err != nil {
				log.Debug("sstp control message is malformed", "err", err)
				continue
			}
			switch msg.Type {
			case wire.MsgCallDisconnect:
				s.fail(fmt.Errorf("server disconnected"))
				return
			case wire.MsgEchoRequest:
				resp, _ := wire.EncodeControl(wire.MsgEchoResponse, nil)
				_ = s.writePacket(resp)
			case wire.MsgCallConnected:
			default:
				log.Debug("sstp control message was ignored", "type", msg.Type)
			}
			continue
		}

		// Data packet. Once the link is up its payload is an IP packet bound for the
		// TUN; before that (and for LCP echoes afterwards) it is PPP control.
		if ipPacket, ok := ppp.IsIP(body); ok {
			select {
			case <-s.ipReady:
				if _, err := s.cfg.Device.Write(ipPacket); err != nil {
					log.Debug("sstp packet was not delivered", "err", err)
				}
			default:
			}
			continue
		}
		s.ppp.Receive(body)
	}
}

func (s *session) outboundLoop() {
	buf := make([]byte, 65535)
	for {
		n, err := s.cfg.Device.Read(buf)
		if err != nil {
			s.fail(fmt.Errorf("read inner packet: %w", err))
			return
		}
		pkt, err := wire.EncodeData(ppp.EncapsulateIP(buf[:n]))
		if err != nil {
			log.Debug("sstp packet was not encoded", "err", err)
			continue
		}
		if err := s.writePacket(pkt); err != nil {
			s.fail(fmt.Errorf("write: %w", err))
			return
		}
	}
}

func (s *session) Wait(ctx context.Context) error {
	select {
	case <-s.done:
		return s.err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *session) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		if !s.closed {
			s.closed = true
		}
		s.mu.Unlock()
		close(s.done)
		if s.cfg.Device != nil {
			_ = s.cfg.Device.Close()
		}
		if s.tlsConn != nil {
			_ = s.tlsConn.Close()
		}
	})
	return s.err()
}

func (s *session) err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeErr
}
