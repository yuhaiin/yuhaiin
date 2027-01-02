// Package anyconnect is the public entry point for the Cisco AnyConnect SSL VPN
// protocol — the wire protocol OpenConnect and ocserv speak, specified as
// draft-mavrogiannopoulos-openconnect.
//
// The tunnel runs over HTTPS: an XML credential exchange, then a CONNECT whose
// response headers carry the client's address, netmask, DNS and MTU, after which
// the same TLS connection carries IP packets under an 8-octet framing. There is
// no PPP layer — unlike SSTP, addressing is negotiated in HTTP headers.
//
// Dial returns the negotiated Result for the caller to apply.
package anyconnect

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	engine "github.com/Asutorufa/yuhaiin/pkg/net/proxy/anyconnect/internal/protocol"
	client "github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/session"
)

// defaultPort is the HTTPS port AnyConnect servers listen on.
const defaultPort = 443

// keepaliveInterval holds an idle connection open through NAT and stateful
// firewalls. The server advertises its own preference, but a client-side floor
// keeps the tunnel alive against middleboxes with shorter timeouts.
const keepaliveInterval = 20 * time.Second

// Config holds the parameters for one AnyConnect tunnel.
type Config struct {
	DialContext func(context.Context, string, string) (net.Conn, error)
	Server      string // server host or IP (required)
	Port        int    // HTTPS port (default 443)
	Username    string // (required)
	Password    string // (required)
	// Insecure skips TLS certificate verification, for self-signed test servers.
	Insecure bool
	// NoDTLS keeps the tunnel on TLS even when the server offers a UDP channel.
	NoDTLS bool
	// MTU limits the inner path MTU reported to the server; zero uses the default.
	MTU int
	// Device exchanges inner packets with the tunnel. The session closes it.
	Device io.ReadWriteCloser
}

func (c *Config) validate() error {
	switch {
	case c.Server == "":
		return fmt.Errorf("anyconnect: server is required")
	case c.Username == "":
		return fmt.Errorf("anyconnect: user is required")
	case c.Password == "":
		return fmt.Errorf("anyconnect: password is required")
	}
	return nil
}

// Dial authenticates, opens the tunnel and returns the addressing that the server assigned.
func Dial(ctx context.Context, cfg Config) (client.Session, client.Result, error) {
	if err := cfg.validate(); err != nil {
		return nil, client.Result{}, err
	}
	port := cfg.Port
	if port == 0 {
		port = defaultPort
	}
	addr := net.JoinHostPort(cfg.Server, strconv.Itoa(port))

	dialer := &net.Dialer{}
	tlsCfg := &tls.Config{
		ServerName:         cfg.Server,
		InsecureSkipVerify: cfg.Insecure, //nolint:gosec // opt-in; documented
		MinVersion:         tls.VersionTLS12,
	}

	var conn *tls.Conn
	var err error
	if cfg.DialContext != nil {
		var raw net.Conn
		raw, err = cfg.DialContext(ctx, "tcp", addr)
		if err == nil {
			conn = tls.Client(raw, tlsCfg)
			err = conn.HandshakeContext(ctx)
			if err != nil {
				conn.Close()
			}
		}
	} else {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	}
	if err != nil {
		return nil, client.Result{}, fmt.Errorf("anyconnect: connect %s: %w", addr, err)
	}

	// The Host header must carry the port whenever it is not the default, since
	// servers match their virtual host on it.
	host := cfg.Server
	if port != defaultPort {
		host = addr
	}
	c := engine.NewClient(conn, cfg.Device, engine.ClientConfig{
		Host:     host,
		Hostname: "yuhaiin",
		Username: cfg.Username,
		Password: cfg.Password,
		BaseMTU:  cfg.MTU,
		NoDTLS:   cfg.NoDTLS,
		DialUDP:  dtlsDialer(cfg.DialContext),
	})

	// Handshake is synchronous; the context bounds it by closing the connection,
	// which unblocks the read in progress.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	tcfg, err := c.Handshake()
	if err != nil {
		conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, client.Result{}, fmt.Errorf("anyconnect: %w", ctxErr)
		}
		return nil, client.Result{}, client.WrapAuth(err, engine.ErrAuth)
	}
	log.Info("anyconnect tunnel is up", "address", tcfg.Address, "mtu", tcfg.MTU)

	// Bring up the UDP data channel if the server offered one. This is best
	// effort by design: the tunnel already works over TLS, and the protocol
	// treats that as the fallback whenever UDP is unavailable.
	if !cfg.NoDTLS {
		c.StartDTLS()
	}

	sess := &session{engine: c, device: cfg.Device, errc: make(chan error, 1)}
	go func() { sess.errc <- c.Run(keepaliveInterval) }()

	res := client.Result{
		AssignedIP: tcfg.Address,
		Netmask:    tcfg.Netmask,
		DNS:        tcfg.DNS,
		MTU:        tcfg.MTU,
	}
	return sess, res, nil
}

// session is a running AnyConnect tunnel implementing client.Session.
type session struct {
	engine *engine.Client
	device io.Closer
	errc   chan error
}

func (s *session) Wait(ctx context.Context) error {
	select {
	case err := <-s.errc:
		return err
	case <-ctx.Done():
		_ = s.Close()
		return ctx.Err()
	}
}

func (s *session) Close() error {
	err := s.engine.Close()
	_ = s.device.Close()
	return err
}

// dtlsDialer opens the DTLS socket through the same dialer as the TLS
// control connection, so both are protected from Yuhaiin's own TUN.
func dtlsDialer(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string) (net.Conn, error) {
	if dial == nil {
		return nil
	}
	return func(ctx context.Context, address string) (net.Conn, error) { return dial(ctx, "udp", address) }
}
