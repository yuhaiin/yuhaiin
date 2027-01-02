package l2tp

import "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight"

// StackDiagnostic supports both routed IP and Ethernet tunnel adapters.
func (c *Client) StackDiagnostic(limit int) lightweight.StackDiagnostics {
	if provider, ok := c.network.(lightweight.DiagnosticProvider); ok {
		return provider.StackDiagnostic(limit)
	}
	return lightweight.StackDiagnostics{}
}
