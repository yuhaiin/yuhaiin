package resolver

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

func init() {
	Register("tcp", NewTCP)
}

func NewTCP(config Config) (Transport, error) {
	return newTCP(config, "53", nil)
}

// ParseAddr
// host eg: cloudflare-dns.com, https://cloudflare-dns.com, 1.1.1.1:853
func ParseAddr(netType string, host, defaultPort string) (netapi.Address, error) {
	if i := strings.Index(host, "://"); i != -1 {
		host = host[i+3:]
	}

	if i := strings.IndexByte(host, '/'); i != -1 {
		host = host[:i]
	}

	_, _, err := net.SplitHostPort(host)
	if err != nil {
		e, ok := errors.AsType[*net.AddrError](err)
		if !ok || !strings.Contains(e.Err, "missing port in address") {
			if ok && strings.Contains(e.Err, "too many colons in address") {
				if _, er := netip.ParseAddr(host); er != nil {
					return nil, fmt.Errorf("split host port failed: %w", err)
				}
			}
		}

		host = net.JoinHostPort(host, defaultPort)
	}

	addr, err := netapi.ParseAddress(netType, host)
	if err != nil {
		return nil, fmt.Errorf("parse address failed: %w", err)
	}

	return addr, nil
}

// tcpDo runs one query on a connection of its own.
func tcpDo(ctx context.Context, addr netapi.Address, config Config, tlsConfig *tls.Config, b *Request) (*dns.Msg, error) {
	t := &tcpTransport{addr: addr, dialer: config.Dialer, tlsConfig: tlsConfig}
	conn, err := t.dial(ctx)
	if err != nil {
		return new(dns.Msg), err
	}
	defer conn.Close()
	msg, _, err := exchange(ctx, conn, b, queryDeadline(ctx))
	return msg, err
}

func queryDeadline(ctx context.Context) time.Time {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline
	}
	return time.Now().Add(5 * time.Second)
}

// exchange sends a query and reads its answer. reusable reports that the
// connection is ready for another query.
func exchange(ctx context.Context, conn net.Conn, b *Request, deadline time.Time) (p *dns.Msg, reusable bool, err error) {
	p = new(dns.Msg)
	if err := conn.SetDeadline(deadline); err != nil {
		return p, false, fmt.Errorf("set deadline failed: %w", err)
	}
	// A deadline in the past interrupts the pending read or write.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() {
			reusable = false
		}
	}()

	// The query follows its length in one write, so that both share a segment
	// or a TLS record.
	query := pool.GetBytes(2 + len(b.Bytes()))
	binary.BigEndian.PutUint16(query, uint16(len(b.Bytes())))
	copy(query[2:], b.Bytes())
	_, err = conn.Write(query)
	pool.PutBytes(query)
	if err != nil {
		return p, false, fmt.Errorf("write data failed: %w", err)
	}

	var length [2]byte
	if _, err = io.ReadFull(conn, length[:]); err != nil {
		return p, false, fmt.Errorf("read data length from server failed: %w", err)
	}

	p.Data = make([]byte, dns.MsgPrefixSize+int(binary.BigEndian.Uint16(length[:])))
	_, err = io.ReadFull(conn, p.Data[dns.MsgPrefixSize:])
	if err != nil {
		return p, false, fmt.Errorf("read data from server failed: %w", err)
	}

	err = p.Unpack()
	// After an answer to something else, the next one could be off as well.
	return p, err == nil && p.ID == b.ID, err
}

const (
	// Servers close idle connections after a few seconds to minutes. Keeping
	// them for longer only costs a failed attempt.
	tcpIdleTimeout  = 30 * time.Second
	tcpMaxIdleConns = 8
)

// tcpTransport reuses connections for one query after another (RFC 7766).
type tcpTransport struct {
	addr      netapi.Address
	dialer    netapi.Proxy
	tlsConfig *tls.Config

	mu     sync.Mutex
	idle   []*idleConn // the most recently used last
	closed bool
}

type idleConn struct {
	net.Conn
	expire *time.Timer
}

func (t *tcpTransport) dial(ctx context.Context) (net.Conn, error) {
	conn, err := t.dialer.Conn(ctx, t.addr)
	if err != nil {
		return nil, fmt.Errorf("tcp dial failed: %w", err)
	}
	if t.tlsConfig != nil {
		conn = tls.Client(conn, t.tlsConfig)
	}
	return conn, nil
}

// takeIdle returns nil if there is no idle connection.
func (t *tcpTransport) takeIdle() net.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.idle)
	if n == 0 {
		return nil
	}
	c := t.idle[n-1]
	t.idle[n-1] = nil
	t.idle = t.idle[:n-1]
	c.expire.Stop()
	return c.Conn
}

func (t *tcpTransport) putIdle(conn net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || len(t.idle) >= tcpMaxIdleConns {
		_ = conn.Close()
		return
	}
	c := &idleConn{Conn: conn}
	c.expire = time.AfterFunc(tcpIdleTimeout, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		// Otherwise a query took it while the timer fired.
		if i := slices.Index(t.idle, c); i >= 0 {
			t.idle = slices.Delete(t.idle, i, i+1)
			_ = c.Close()
		}
	})
	t.idle = append(t.idle, c)
}

func (t *tcpTransport) Do(ctx context.Context, b *Request) (*dns.Msg, error) {
	deadline := queryDeadline(ctx)
	if conn := t.takeIdle(); conn != nil {
		// The server may have closed the connection, or the network lost it
		// without notice. Leave time to ask again on a new one.
		msg, reusable, err := exchange(ctx, conn, b, time.Now().Add(time.Until(deadline)/2))
		if reusable {
			t.putIdle(conn)
			return msg, nil
		}
		_ = conn.Close()
		if err == nil || ctx.Err() != nil {
			return msg, err
		}
	}

	conn, err := t.dial(ctx)
	if err != nil {
		return new(dns.Msg), err
	}
	msg, reusable, err := exchange(ctx, conn, b, deadline)
	if reusable {
		t.putIdle(conn)
	} else {
		_ = conn.Close()
	}
	return msg, err
}

func (t *tcpTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for _, c := range t.idle {
		c.expire.Stop()
		_ = c.Close()
	}
	t.idle = nil
	return nil
}

func newTCP(config Config, defaultPort string, tlsConfig *tls.Config) (Transport, error) {
	addr, err := ParseAddr("tcp", config.Host, defaultPort)
	if err != nil {
		return nil, fmt.Errorf("parse addr failed: %w", err)
	}

	return &tcpTransport{addr: addr, dialer: config.Dialer, tlsConfig: tlsConfig}, nil
}
