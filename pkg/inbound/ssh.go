package inbound

import (
	"errors"
	"net/netip"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/processnet"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/sshserver"
)

func listenSSH(config contract.Inbound, handler netapi.Handler, ranges [2]netip.Prefix, dialer processnet.HostLoopbackDialer) (netapi.Accepter, error) {
	if config.Authentication != nil {
		return nil, errors.New("ssh inbound requires dedicated SSH public-key authentication")
	}
	network := config.Network
	if network.Type != contract.NetworkTCPUDP || network.TCPUDP.UDP != contract.UDPTCPOnly && network.TCPUDP.UDP != contract.UDPDisabled ||
		len(config.Transports) != 0 {
		return nil, errors.New("ssh inbound requires TCP-only networking without transports")
	}
	p := config.Protocol.SSH
	return sshserver.NewServer(sshserver.Config{
		Listen: network.TCPUDP.Host, InboundID: config.ID, NamespaceMode: p.NamespaceMode,
		CgroupRoot: p.CgroupRoot, HostKey: p.HostKey,
		Username: p.Username, AuthorizedKey: p.AuthorizedKey,
		UID: p.UID, GID: p.GID, ParentUID: p.ParentNamespaceUID, ParentGID: p.ParentNamespaceGID, Shell: p.Shell, Timezone: p.Timezone, MTU: p.MTU,
		SFTPReadOnlyPaths: p.SFTPReadOnlyPaths,
		GatewayIPv4:       p.GatewayIPv4, SessionIPv4: p.SessionIPv4,
		GatewayIPv6: p.GatewayIPv6, SessionIPv6: p.SessionIPv6,
		FakeIPRanges: ranges,
		IPv6:         p.IPv6, MaxSessions: p.MaxSessions,
		AllowUnsafeShell: p.AllowUnsafeShell,
		HostLoopback:     sshHostLoopbackMappings(p), HostLoopbackDialer: dialer,
	}, handler)
}

// sshHostLoopbackMappings returns the enabled, validated mappings of an SSH
// inbound; disabled forwarding yields none.
func sshHostLoopbackMappings(p *contract.SSHProtocol) []processnet.HostLoopbackMapping {
	if p.HostLoopback == nil || !p.HostLoopback.Enabled {
		return nil
	}
	out := make([]processnet.HostLoopbackMapping, len(p.HostLoopback.Mappings))
	for i, m := range p.HostLoopback.Mappings {
		out[i] = processnet.HostLoopbackMapping{Network: m.Protocol, Session: m.Session(), Host: m.Host()}
	}
	return out
}
