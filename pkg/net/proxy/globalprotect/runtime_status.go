package globalprotect

import (
	"errors"
	"net"
	"time"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/node"
)

var _ contract.NodeRuntimeStatusProvider = (*Client)(nil)

// NodeRuntimeStatus reads the existing native session without constructing,
// authenticating or probing a new tunnel. Error details are deliberately bounded.
func (c *Client) NodeRuntimeStatus() contract.ProtocolRuntimeStatus {
	s := contract.ProtocolRuntimeStatus{State: "unknown", UpdatedAt: time.Now().Unix()}
	if c.done == nil {
		return s
	}
	switch err := c.Err(); {
	case err == nil:
		s.State = "connected"
	case errors.Is(err, errAuthenticationRejected) || errors.Is(err, ErrInteractiveAuth):
		s.State = "authentication_failed"
	case errors.Is(err, errGatewayIdleDisconnect):
		s.State = "idle"
	case errors.Is(err, net.ErrClosed):
		s.State = "closed"
	default:
		s.State = "failed"
		s.LastError = "native tunnel session failed"
	}
	return s
}
