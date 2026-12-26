package resolver

import (
	"context"
	"crypto/tls"
	"sync/atomic"

	"encoding/binary"
	"errors"
	"fmt"
	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"io"
	"net"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
	"github.com/apernet/quic-go"
	"golang.org/x/net/http2"
)

func init() {
	Register("doq", NewDoQ)
}

type doq struct {
	conn       net.PacketConn
	connection *quic.Conn
	host       netapi.Address
	dialer     netapi.PacketProxy

	servername string
	pqMode     string

	// mu guards conn, connection and closed.
	mu     sync.RWMutex
	closed bool

	// ctx ends with Close, so that a dial holding mu can not delay it.
	ctx    context.Context
	cancel context.CancelFunc
}

func NewDoQ(config Config) (Transport, error) {
	addr, err := ParseAddr("udp", config.Host, "784")
	if err != nil {
		return nil, fmt.Errorf("parse addr failed: %w", err)
	}

	if config.Servername == "" {
		config.Servername = addr.Hostname()
	}

	ctx, cancel := context.WithCancel(context.Background())
	d := &doq{
		ctx:        ctx,
		cancel:     cancel,
		dialer:     config.Dialer,
		host:       addr,
		servername: config.Servername,
		pqMode:     config.PQMode,
	}

	return d, nil
}

func (d *doq) Do(ctx context.Context, b *Request) (p *dns.Msg, err error) {
	p = new(dns.Msg)
	session, err := d.initSession(ctx)
	if err != nil {
		return p, fmt.Errorf("init session failed: %w", err)
	}

	conn, err := session.OpenStreamSync(ctx)
	if err != nil {
		return p, fmt.Errorf("open stream failed: %w", err)
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(time.Second * 5)
	}

	err = conn.SetWriteDeadline(deadline)
	if err != nil {
		conn.Close()
		return p, fmt.Errorf("set deadline failed: %w", err)
	}

	buf := pool.GetBytes(2 + len(b.Bytes()))
	defer pool.PutBytes(buf)

	binary.BigEndian.PutUint16(buf, uint16(len(b.Bytes())))
	copy(buf[2:], b.Bytes())

	if _, err = conn.Write(buf); err != nil {
		conn.Close()
		return p, fmt.Errorf("write dns req failed: %w", err)
	}

	// close to make server io.EOF
	if err = conn.Close(); err != nil {
		return p, fmt.Errorf("close stream failed: %w", err)
	}

	_ = conn.SetReadDeadline(deadline)

	var length uint16
	err = binary.Read(conn, binary.BigEndian, &length)
	if err != nil {
		return p, fmt.Errorf("read dns response length failed: %w", err)
	}

	p.Data = make([]byte, dns.MsgPrefixSize+int(length))
	_, err = io.ReadFull(conn, p.Data[dns.MsgPrefixSize:])
	if err != nil {
		return p, fmt.Errorf("read dns server response failed: %w", err)
	}

	err = p.Unpack()
	return p, err
}

func (d *doq) Close() error {
	d.cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true

	var err error
	if d.connection != nil {
		er := d.connection.CloseWithError(quic.ApplicationErrorCode(quic.NoError), "")
		if er != nil {
			err = errors.Join(err, er)
		}
		d.connection = nil
	}

	if d.conn != nil {
		er := d.conn.Close()
		if er != nil {
			err = errors.Join(err, er)
		}
		d.conn = nil
	}

	return err
}

type DOQBufferWrapConn struct {
	direct.BufferPacketConn
	localAddrSalt string
}

func (d *DOQBufferWrapConn) LocalAddr() net.Addr {
	return &doqWrapLocalAddr{d.BufferPacketConn.LocalAddr(), d.localAddrSalt}
}

// doqWrapLocalAddr make doq packetConn local addr is different, otherwise the quic-go will panic
// see: https://github.com/quic-go/quic-go/issues/3727
type doqWrapLocalAddr struct {
	net.Addr
	salt string
}

func (a *doqWrapLocalAddr) String() string {
	return fmt.Sprintf("doq.%s--%s", a.Addr.String(), a.salt)
}

var doqConnID atomic.Uint64

func (d *doq) initSession(ctx context.Context) (*quic.Conn, error) {
	d.mu.RLock()
	connection := d.connection
	d.mu.RUnlock()

	if connection != nil && connection.Context().Err() == nil {
		return connection, nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed {
		return nil, net.ErrClosed
	}

	if d.connection != nil {
		select {
		case <-d.connection.Context().Done():
			_ = d.connection.CloseWithError(quic.ApplicationErrorCode(quic.NoError), "")
			d.connection = nil

		default:
			return d.connection, nil
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(d.ctx, cancel)()

	if d.conn != nil {
		d.conn.Close()
		d.conn = nil
	}

	if d.conn == nil {
		conn, err := d.dialer.PacketConn(ctx, d.host)
		if err != nil {
			return nil, err
		}
		d.conn = conn
	}

	session, err := quic.Dial(
		ctx,
		&DOQBufferWrapConn{
			direct.NewBufferPacketConn(d.conn),
			fmt.Sprint(doqConnID.Add(1))},
		d.host,
		func() *tls.Config {
			cfg := &tls.Config{
				NextProtos: []string{"http/1.1", "doq-i02", "doq-i01", "doq-i00", "doq", "dq", http2.NextProtoTLS},
				ServerName: d.servername,
			}
			ytls.ApplyPQPolicy(cfg, d.pqMode)
			return cfg
		}(),
		// A QUIC Initial must fit an IPv6 minimum-MTU path, including the
		// 40-byte IPv6 and 8-byte UDP headers. Larger defaults require IP
		// fragmentation inside 1280-byte VPNs before PMTU discovery can run.
		&quic.Config{InitialPacketSize: 1200},
	)
	if err != nil {
		_ = d.conn.Close()
		d.conn = nil
		return nil, fmt.Errorf("quic dial failed: %w", err)
	}

	d.connection = session
	return session, nil
}
