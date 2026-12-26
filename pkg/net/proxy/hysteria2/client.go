package hysteria2

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/dialer"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/hysteria2/internal/obfs"
	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"github.com/Asutorufa/yuhaiin/pkg/register"
)

func init() {
	register.RegisterProtocol("hysteria2", NewClient)
}

// Client shares one QUIC connection, with independent TCP streams and UDP sessions.
// Gecko and HTTP masquerade configuration are deferred; they are
// intentionally absent from the public contract until their lifecycle is supported.
type Client struct {
	netapi.EmptyDispatch
	config    contractnode.Hysteria2
	parent    netapi.Proxy
	ctx       context.Context
	cancel    context.CancelFunc
	fallback  ytls.PQFallbackLog
	closeOnce sync.Once
	closeErr  error

	mu        sync.Mutex // guards the fields below
	session   *nativeClientSession
	preferred *net.UDPAddr
	setup     *sessionSetup // non-nil while a session is being established
}

// sessionSetup is one session establishment shared by every caller that needs
// it. The results may be read once done is closed.
type sessionSetup struct {
	state   *netapi.Context
	done    chan struct{}
	session *nativeClientSession
	err     error
}

func validateOptions(auth, salamander string, up, down uint64) error {
	if auth == "" {
		return errors.New("hysteria2 auth must not be empty")
	}
	if salamander != "" && len(salamander) < 4 {
		return errors.New("hysteria2 Salamander password must be at least 4 bytes")
	}
	for _, v := range []uint64{up, down} {
		if v != 0 && v < 65536 {
			return errors.New("hysteria2 bandwidth must be zero or at least 65536 bytes/second")
		}
	}
	return nil
}

func NewClient(config contractnode.Hysteria2, parent netapi.Proxy) (netapi.Proxy, error) {
	if err := validateOptions(config.Auth, config.SalamanderPassword, config.UploadBPS, config.DownloadBPS); err != nil {
		return nil, err
	}
	if config.Host == "" {
		return nil, errors.New("hysteria2 server host is empty")
	}
	if err := validateHopAddresses(config); err != nil {
		return nil, err
	}
	if _, err := hopIntervalConfig(config); err != nil {
		return nil, err
	}
	if _, err := ytls.NormalizePQMode(config.TLS.PQMode); err != nil {
		return nil, fmt.Errorf("hysteria2: %w", err)
	}
	if register.IsZero(parent) {
		parent = nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{config: config, parent: parent, ctx: ctx, cancel: cancel}, nil
}

// getSession returns the live session or waits for one to be established.
// Establishment is shared: a caller giving up only stops its own waiting, and
// the session it asked for remains available to the others.
func (c *Client) getSession(ctx context.Context) (*nativeClientSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if c.session != nil && c.session.Context().Err() == nil {
		session := c.session
		c.mu.Unlock()
		return session, nil
	}
	setup := c.setup
	if setup == nil {
		// The caller may return, and reuse or modify its context, before setup
		// finishes. Work on a copy that keeps its routing options.
		setup = &sessionSetup{state: netapi.ForkContext(context.WithoutCancel(ctx)), done: make(chan struct{})}
		c.setup = setup
		stale := c.session
		c.session = nil
		go c.runSetup(setup, stale, c.preferred)
	}
	c.mu.Unlock()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-setup.done:
	}
	netapi.GetContext(ctx).SetInterface(setup.state.GetInterface())
	return setup.session, setup.err
}

func (c *Client) runSetup(setup *sessionSetup, stale *nativeClientSession, preferred *net.UDPAddr) {
	defer close(setup.done)
	if stale != nil {
		_ = stale.Close()
	}
	ctx, cancel := context.WithTimeout(netapi.WithoutDNSTrace(setup.state), configuration.Timeout)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	session, winner, err := c.connect(ctx, preferred)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.setup = nil
	if c.ctx.Err() != nil {
		if session != nil {
			_ = session.Close()
		}
		setup.err = net.ErrClosed
		return
	}
	if err != nil {
		// Keep the last known-good endpoint: a transient outage that fails
		// every candidate should not discard it for the next reconnect.
		log.Debug("hysteria2 session setup failed", "host", c.config.Host, "err", err)
		setup.err = err
		return
	}
	c.fallback.LogTLS("hysteria2", session.conn.ConnectionState().TLS)
	c.session, setup.session = session, session
	if winner != nil {
		log.Debug("hysteria2 happy eyeballs selected endpoint", "host", c.config.Host, "remote", winner, "previous", preferred)
		c.preferred = winner
	}
}

// connect establishes one session. The returned endpoint is nil unless it was
// selected by Happy Eyeballs.
func (c *Client) connect(ctx context.Context, preferred *net.UDPAddr) (*nativeClientSession, *net.UDPAddr, error) {
	server, ports, err := parseServerAddress(c.config.Host)
	if err != nil {
		return nil, nil, err
	}
	cfg := c.config.TLS
	tlsConfig := ytls.ParseTLSConfig(ytls.TLSConfig{Enable: true, ServerNames: cfg.ServerNames, CACert: cfg.CACert, InsecureSkipVerify: cfg.InsecureSkipVerify, ECHConfig: cfg.ECHConfig, PQMode: cfg.PQMode})
	// Chrome's ClientHello does not support VerifyConnection, which
	// ParseTLSConfig sets only to log a classical fallback. runSetup logs it
	// instead when the native TLS stack reports the group; Chrome's does not.
	tlsConfig.VerifyConnection = nil
	chromeParrot := !shouldDisableChromeParrot(cfg)
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = server.Hostname()
	}
	if c.config.HappyEyeballs || (len(c.config.HopAddresses) == 0 && ports == nil) {
		// Ordinary hostnames race all resolved A/AAAA records automatically.
		// Explicit relay lists can opt in instead of periodic address hopping.
		answers, err := happyEyeballsAnswers(ctx, c.config, preferred)
		if err != nil {
			return nil, nil, err
		}
		preferIPv4 := netapi.GetContext(ctx).ConnOptions().Resolver().Mode() == netapi.ResolverModePreferIPv4
		session, winner, err := raceHappyEyeballsv2(ctx, answers, preferred, preferIPv4, func(attempt context.Context, remote *net.UDPAddr) (*nativeClientSession, error) {
			factory := &connFactory{ctx: attempt, hopCtx: c.ctx, parent: c.parent, password: c.config.SalamanderPassword}
			return dialNativeSession(attempt, factory, remote, c.config.Auth, tlsConfig, c.config.UploadBPS, c.config.DownloadBPS, chromeParrot)
		})
		if err != nil {
			return nil, nil, fmt.Errorf("hysteria2 connect: %w", err)
		}
		return session, winner, nil
	}

	var serverAddr net.Addr
	if len(c.config.HopAddresses) != 0 {
		serverAddr, err = resolveAddressHops(ctx, c.config)
		if err != nil {
			return nil, nil, err
		}
	} else {
		remote, err := resolveHopAddress(ctx, server)
		if err != nil {
			return nil, nil, err
		}
		serverAddr = remote
		if ports != nil {
			if remote.Zone != "" {
				return nil, nil, errors.New("hysteria2 port hopping does not support scoped IPv6 addresses")
			}
			serverAddr = &addressHopAddr{Addr: remote, targets: []hopTarget{{ip: remote.IP, ports: ports.Ports()}}}
		}
	}
	interval, err := hopIntervalConfig(c.config)
	if err != nil {
		return nil, nil, err
	}
	factory := &connFactory{ctx: ctx, hopCtx: c.ctx, parent: c.parent, password: c.config.SalamanderPassword, hopInterval: interval}
	session, err := dialNativeSession(ctx, factory, serverAddr, c.config.Auth, tlsConfig, c.config.UploadBPS, c.config.DownloadBPS, chromeParrot)
	if err != nil {
		return nil, nil, fmt.Errorf("hysteria2 connect: %w", err)
	}
	return session, nil, nil
}

func (c *Client) Conn(ctx context.Context, addr netapi.Address) (net.Conn, error) {
	session, err := c.getSession(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, configuration.Timeout)
	defer cancel()
	return session.TCPContext(ctx, addr.String())
}

func (c *Client) PacketConn(ctx context.Context, _ netapi.Address) (net.PacketConn, error) {
	session, err := c.getSession(ctx)
	if err != nil {
		return nil, err
	}
	udp, err := session.UDP()
	if err != nil {
		return nil, err
	}
	return newPacketConn(udp, session.local), nil
}

func (c *Client) Ping(context.Context, netapi.Address) (uint64, error) {
	return 0, errors.ErrUnsupported
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		// No setup can start once c.ctx is done; wait for a running one.
		c.mu.Lock()
		setup := c.setup
		c.mu.Unlock()
		if setup != nil {
			<-setup.done
		}
		c.mu.Lock()
		session := c.session
		c.mu.Unlock()
		if session != nil {
			c.closeErr = session.Close()
		}
		if c.parent != nil {
			c.closeErr = errors.Join(c.closeErr, c.parent.Close())
		}
	})
	return c.closeErr
}

type connFactory struct {
	local       net.Addr
	ctx         context.Context
	parent      netapi.Proxy
	password    string
	hopCtx      context.Context
	hopInterval hopInterval
}

func (f *connFactory) New(remote net.Addr) (net.PacketConn, error) {
	var conn net.PacketConn
	var err error
	if hop, ok := remote.(*addressHopAddr); ok {
		conn, err = newAddressHopPacketConn(f.ctx, f.hopCtx, hop, f.hopInterval, f.listenPacket)
	} else {
		conn, err = f.listenPacket(f.ctx, remote)
	}
	if err != nil {
		return nil, err
	}
	f.local = conn.LocalAddr()
	if f.password != "" {
		wrapped, err := obfs.WrapPacketConnSalamander(conn, []byte(f.password))
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = wrapped
	}
	return conn, nil
}

func (f *connFactory) listenPacket(ctx context.Context, remote net.Addr) (net.PacketConn, error) {
	var conn net.PacketConn
	var err error
	if f.parent == nil {
		network := "udp"
		if udp, ok := remote.(*net.UDPAddr); ok {
			// Select the family explicitly instead of relying on a dual-stack
			// wildcard socket, including when hopping between IPv4 and IPv6.
			network = "udp6"
			if udp.IP.To4() != nil {
				network = "udp4"
			}
		}
		conn, err = dialer.ListenPacket(ctx, network, "", func(o *dialer.Options) {
			if udp, ok := remote.(*net.UDPAddr); ok {
				o.PacketConnHintAddress = udp
			}
		})
	} else {
		addr, e := netapi.ParseSysAddr(remote)
		if e != nil {
			return nil, e
		}
		conn, err = f.parent.PacketConn(ctx, addr)
	}
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// shouldDisableChromeParrot returns true when the configured TLS options
// require Go's native crypto/tls QUIC stack instead of quic-go's ChromeParrot
// uTLS preset (which hardcodes classical Chrome SignatureSchemes without
// ML-DSA, keeps classical X25519 key share fallback, and sends GREASE ECH).
func shouldDisableChromeParrot(cfg contractnode.TLS) bool {
	if strings.EqualFold(strings.TrimSpace(cfg.PQMode), ytls.PQModeRequire) || len(cfg.ECHConfig) > 0 {
		return true
	}
	for _, raw := range cfg.CACert {
		rest := raw
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			parsed, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			if strings.HasPrefix(cert.DetectKeyAlgorithm(parsed.PublicKey), "mldsa") {
				return true
			}
		}
	}
	return false
}
