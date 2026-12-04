package resolver

import (
	"bytes"
	"context"
	"crypto/tls"

	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"fmt"
	"io"
	"net/http"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
	"github.com/Asutorufa/yuhaiin/pkg/net/relay"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

func init() {
	Register("doh3", NewDoH3)
}

func NewDoH3(config Config) (Transport, error) {
	u, err := parseDohUrl(config.Host)
	if err != nil {
		return nil, fmt.Errorf("get request failed: %w", err)
	}

	tlsConfig := &tls.Config{
		ServerName: config.serverName(u),
	}
	ytls.ApplyPQPolicy(tlsConfig, config.PQMode)

	tr := &http3.Transport{
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			ad, err := netapi.ParseAddress("udp", addr)
			if err != nil {
				return nil, err
			}

			conn, err := config.Dialer.PacketConn(ctx, ad)
			if err != nil {
				return nil, err
			}

			c := &DOQBufferWrapConn{direct.NewBufferPacketConn(conn), fmt.Sprint(doqIgGenerate.Generate())}
			return quic.Dial(ctx, c, ad, tlsCfg, cfg)
		},
		TLSClientConfig: tlsConfig,
	}

	uri := u.String()

	return TransportFunc(func(ctx context.Context, b *Request) (p *dns.Msg, err error) {
		p = new(dns.Msg)
		req, err := newDohRequest(ctx, http.MethodPost, uri, b.Bytes())
		if err != nil {
			return p, err
		}

		resp, err := tr.RoundTrip(req)
		if err != nil {
			return p, fmt.Errorf("doh post failed: %w", err)
		}

		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_, _ = relay.Copy(io.Discard, resp.Body)
			return p, fmt.Errorf("doh post return code: %d", resp.StatusCode)
		}

		if resp.ContentLength <= 0 {
			return p, fmt.Errorf("response content length is empty: %d", resp.ContentLength)
		}

		if resp.ContentLength > pool.MaxSegmentSize {
			return p, fmt.Errorf("response content length is too large: %d", resp.ContentLength)
		}

		buf := pool.GetBytes(resp.ContentLength)

		_, err = io.ReadFull(resp.Body, buf)
		if err != nil {
			pool.PutBytes(buf)
			return p, fmt.Errorf("doh3 post failed: %w", err)
		}

		p.Data = bytes.Clone(buf)
		err = p.Unpack()
		return p, err
	}), nil
}
