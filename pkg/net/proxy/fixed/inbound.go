package fixed

import (
	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/register"
)

func init() {
	register.RegisterNetwork(contractinbound.NetworkTCPUDP, func(c contractinbound.TCPUDPNetwork) (netapi.Listener, error) {
		control := ControlAll
		switch c.UDP {
		case contractinbound.UDPTCPOnly, contractinbound.UDPDisabled:
			control = ControlDisableUDP
		case contractinbound.UDPUdpOnly:
			control = ControlDisableTCP
		}
		return NewServer(ServerConfig{Host: c.Host, Control: control})
	})
	// Transparent proxies may name their address themselves.
	register.RegisterListener(contractinbound.ProtocolRedir, func(c contractinbound.RedirProtocol) (netapi.Listener, error) {
		return NewServer(ServerConfig{Host: c.Host, Control: ControlDisableUDP})
	})
	register.RegisterListener(contractinbound.ProtocolTProxy, func(c contractinbound.TProxyProtocol) (netapi.Listener, error) {
		return NewServer(ServerConfig{Host: c.Host, Control: ControlAll})
	})
}
