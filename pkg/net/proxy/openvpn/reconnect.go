package openvpn

import (
	"context"
	"errors"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/openvpn/internal/native"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/reconnect"
)

var _ reconnect.Session = (*Client)(nil)

// NewOutbound connects once, or keeps reconnecting when AutoReconnect is set.
func NewOutbound(cfg Config, upstream netapi.Proxy) (netapi.Proxy, error) {
	if !cfg.AutoReconnect {
		return NewClient(cfg, upstream)
	}
	return reconnect.New(reconnect.Options[*Client]{
		Name:    "openvpn",
		Connect: func(ctx context.Context) (*Client, error) { return connectClient(ctx, cfg, upstream) },
		Fatal:   func(err error) bool { return errors.Is(err, native.ErrAuth) },
	})
}

func (c *Client) Done() <-chan struct{} { return c.session.Done() }
func (c *Client) Err() error            { return c.session.Err() }
