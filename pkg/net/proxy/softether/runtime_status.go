package softether

import (
	"time"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/node"
)

var _ contract.NodeRuntimeStatusProvider = (*Client)(nil)

// NodeRuntimeStatus reads the existing native session without constructing,
// authenticating or probing a new tunnel. Error details are deliberately bounded.
func (c *Client) NodeRuntimeStatus() contract.ProtocolRuntimeStatus {
	s := contract.ProtocolRuntimeStatus{State: "unknown", UpdatedAt: time.Now().Unix()}
	if c.session == nil {
		return s
	}
	if c.running.Load() {
		s.State = "connected"
	} else {
		s.State = "disconnected"
	}
	return s
}
