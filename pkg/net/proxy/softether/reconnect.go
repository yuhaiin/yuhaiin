package softether

import (
	"context"
	"errors"
	"net"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/softether/internal/native"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/reconnect"
)

var _ reconnect.Session = (*Client)(nil)

// NewOutbound connects once, or keeps reconnecting when AutoReconnect is set.
func NewOutbound(cfg Config, upstream netapi.Proxy) (netapi.Proxy, error) {
	if !cfg.AutoReconnect {
		return NewClient(cfg, upstream)
	}
	return reconnect.New(reconnect.Options[*Client]{
		Name:    "softether",
		Connect: func(ctx context.Context) (*Client, error) { return newClientContext(ctx, cfg, upstream) },
		Fatal:   func(err error) bool { return errors.Is(err, native.ErrAuth) },
	})
}

func (c *Client) Done() <-chan struct{} { return c.ctx.Done() }
func (c *Client) Err() error {
	if c.running.Load() {
		return nil
	}
	return net.ErrClosed
}
