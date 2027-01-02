package globalprotect

import (
	"context"
	"errors"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/reconnect"
)

// NewClient connects to a directly addressed GlobalProtect gateway with
// username/password auth. Portal discovery and interactive authentication are
// not attempted. Dropped tunnels are replaced until the proxy is closed.
func NewClient(config Config, upstream netapi.Proxy) (netapi.Proxy, error) {
	if config.InsecureSkipVerify {
		log.Warn("globalprotect TLS certificate verification is disabled")
	}
	return reconnect.New(reconnect.Options[*Client]{
		Name:    "globalprotect",
		Connect: func(ctx context.Context) (*Client, error) { return connectClient(ctx, config, upstream) },
		Fatal: func(err error) bool {
			return errors.Is(err, errAuthenticationRejected) || errors.Is(err, ErrInteractiveAuth)
		},
		Idle: func(err error) bool { return errors.Is(err, errGatewayIdleDisconnect) },
	})
}
