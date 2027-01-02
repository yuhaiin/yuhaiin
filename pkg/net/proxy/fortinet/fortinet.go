// Package fortinet is the public entry point to the Fortinet FortiOS SSL VPN:
// an HTTPS login and config exchange, then a PPP-over-TLS data tunnel.
package fortinet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	ifortinet "github.com/Asutorufa/yuhaiin/pkg/net/proxy/fortinet/internal/protocol"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/otp"
	client "github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/session"
)

// defaultPort is the FortiOS SSL VPN HTTPS port.
const defaultPort = 443

// defaultMaskBits is the netmask the client assumes for its assigned address.
// FortiOS carries no netmask in the config, and the assigned address sits in the
// same subnet the server's pool draws from, so a /24 puts the gateway on-link —
// the shape every other protocol here hands back. -no-route or a full-tunnel
// default route override it when a caller wants different routing.
const defaultMaskBits = 24

// Config is the parsed client configuration.
type Config struct {
	DialContext func(context.Context, string, string) (net.Conn, error)
	Server      string
	Port        int
	Username    string
	Password    string
	Realm       string
	RootCAs     *x509.CertPool
	Insecure    bool
	// NoDTLS keeps the data path on the TLS tunnel even where the gateway
	// advertises the UDP channel.
	NoDTLS bool
	// Token is a one-time code to answer a second-factor challenge with. It is
	// good for one login, since that is what a one-time code means.
	Token string
	// TOTPSecret is a base32 shared secret; when set, codes are generated from
	// it as the gateway asks, so a long-running client survives a reconnect that
	// a single Token would not.
	TOTPSecret string
	// Device exchanges inner packets with the tunnel. The session closes it.
	Device io.ReadWriteCloser
}

// Session is a running Fortinet client.
type Session struct {
	client *ifortinet.Client
}

// Dial authenticates, opens the tunnel, and starts the data path.
func Dial(ctx context.Context, cfg Config) (*Session, client.Result, error) {
	if cfg.Server == "" || cfg.Username == "" {
		return nil, client.Result{}, fmt.Errorf("fortinet: server and user are required")
	}
	port := cfg.Port
	if port == 0 {
		port = defaultPort
	}
	host := net.JoinHostPort(cfg.Server, strconv.Itoa(port))
	base := "https://" + host

	tlsConfig := &tls.Config{
		ServerName:         cfg.Server,
		MinVersion:         tls.VersionTLS12,
		RootCAs:            cfg.RootCAs,
		InsecureSkipVerify: cfg.Insecure,
	}

	if cfg.Insecure {
		log.Warn("fortinet server certificate verification is disabled")
	}

	// Control plane: a cookie-jar client so the SVPNCOOKIE flows to the config
	// fetch.
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: tlsConfig, DialContext: cfg.DialContext, Proxy: nil}}
	token, err := tokenFunc(cfg)
	if err != nil {
		return nil, client.Result{}, err
	}
	fcfg, cookie, err := ifortinet.LoginContext(ctx, hc, base, cfg.Username, cfg.Password, cfg.Realm, token)
	if err != nil {
		// Both refusals reach the caller as client.ErrAuth, and the second is
		// the one that is easy to get wrong: a gateway demanding a second
		// factor this connection cannot answer has refused the credentials,
		// not failed to be reached, so retrying it with backoff buys nothing
		// and counts against the account's lockout budget just the same.
		return nil, client.Result{}, client.WrapAuth(err, ifortinet.ErrAuth, ifortinet.ErrChallenge)
	}
	if fcfg.AssignedIP == nil {
		return nil, client.Result{}, fmt.Errorf("fortinet: server assigned no address")
	}
	if err := ctx.Err(); err != nil {
		return nil, client.Result{}, err
	}

	c, err := dialDataPath(ctx, host, cookie, fcfg, tlsConfig, cfg.Device, !cfg.NoDTLS, cfg.DialContext)
	if err != nil {
		return nil, client.Result{}, err
	}

	res := client.Result{
		AssignedIP: fcfg.AssignedIP,
		Netmask:    net.IP(net.CIDRMask(defaultMaskBits, 32)),
		DNS:        fcfg.DNS,
		MTU:        client.DefaultTunnelMTU,
	}
	log.Info("fortinet tunnel is up", "address", fcfg.AssignedIP)
	return &Session{client: c}, res, nil
}

// tokenFunc builds the second-factor answerer from the configuration: a TOTP
// secret generates a code whenever the gateway asks, a literal token answers
// once, and neither means a challenge fails the login rather than hanging on a
// prompt this client has no way to show.
func tokenFunc(cfg Config) (ifortinet.TokenFunc, error) {
	if cfg.TOTPSecret != "" {
		secret, err := otp.DecodeSecret(cfg.TOTPSecret)
		if err != nil {
			return nil, fmt.Errorf("fortinet: %s: %w", "totp", err)
		}
		return func(c ifortinet.Challenge) (string, error) {
			if c.Message != "" {
				log.Info("fortinet gateway requested a second factor", "message", c.Message)
			}
			return otp.TOTP(secret, time.Now()), nil
		}, nil
	}
	if cfg.Token != "" {
		return func(c ifortinet.Challenge) (string, error) {
			if c.Message != "" {
				log.Info("fortinet gateway requested a second factor", "message", c.Message)
			}
			return cfg.Token, nil
		}, nil
	}
	return nil, nil
}

// dialDataPath brings the tunnel up: always the TLS tunnel first, then the UDP
// data channel alongside it when the gateway advertises one. That is the order
// the reference client uses and the reason the protocol has a fallback at all —
// the TLS carrier stays open underneath, so a UDP path that fails or later dies
// costs nothing but the datagrams in flight.
func dialDataPath(ctx context.Context, host, cookie string, fcfg ifortinet.Config, tlsConfig *tls.Config,
	tun io.ReadWriteCloser, wantDTLS bool, dial func(context.Context, string, string) (net.Conn, error),
) (*ifortinet.Client, error) {
	c, err := dialTLSPath(ctx, host, cookie, fcfg, tlsConfig, tun, dial)
	if err != nil {
		return nil, err
	}
	if !wantDTLS || !fcfg.DTLS {
		return c, nil
	}
	dc, err := dialDTLSChannel(ctx, host, cookie, tlsConfig, dial)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			_ = c.Close()
			return nil, ctxErr
		}
		log.Info("fortinet DTLS is unavailable, staying on TLS", "err", err)
		return c, nil
	}
	if err := ctx.Err(); err != nil {
		_ = dc.Close()
		_ = c.Close()
		return nil, err
	}
	c.AttachDTLS(dc)
	log.Info("fortinet DTLS data channel is up")
	return c, nil
}

// dialDTLSChannel opens the UDP data channel and presents the cookie on it.
func dialDTLSChannel(ctx context.Context, host, cookie string, tlsConfig *tls.Config,
	dial func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	// The UDP channel is the same port number as the HTTPS control plane.
	var udp net.Conn
	var err error
	if dial != nil {
		udp, err = dial(ctx, "udp", host)
	} else {
		udp, err = (&net.Dialer{}).DialContext(ctx, "udp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("fortinet: dialing DTLS channel: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = udp.Close() })
	dc, err := ifortinet.DialDTLS(udp, cookie, tlsConfig)
	stop()
	if ctxErr := ctx.Err(); ctxErr != nil {
		if dc != nil {
			_ = dc.Close()
		}
		_ = udp.Close()
		return nil, ctxErr
	}
	if err != nil {
		_ = udp.Close()
		return nil, err
	}
	return dc, nil
}

func dialTLSPath(ctx context.Context, host, cookie string, fcfg ifortinet.Config, tlsConfig *tls.Config,
	tun io.ReadWriteCloser, dial func(context.Context, string, string) (net.Conn, error),
) (*ifortinet.Client, error) {
	var raw net.Conn
	var err error
	if dial != nil {
		raw, err = dial(ctx, "tcp", host)
	} else {
		raw, err = (&net.Dialer{}).DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("fortinet: dialing tunnel: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn := tls.Client(raw, tlsConfig)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("fortinet: TLS handshake: %w", err)
	}
	if _, err := conn.Write(ifortinet.TunnelRequest(host, cookie)); err != nil {
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("fortinet: sending tunnel request: %w", err)
	}
	c, err := ifortinet.RunClientContext(ctx, conn, fcfg, tun)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	stop()
	if err := ctx.Err(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// Wait blocks until the session ends or ctx is cancelled.
func (s *Session) Wait(ctx context.Context) error { return s.client.WaitContext(ctx) }

// Close tears the session down.
func (s *Session) Close() error { return s.client.Close() }
