package register

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"

	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
)

func init() {
	RegisterProtocol("none", func(_ contractnode.None, p netapi.Proxy) (netapi.Proxy, error) {
		return p, nil
	})
	// "warp" is a historical typo kept in the persisted protocol name.
	RegisterProtocol("bootstrap_dns_warp", func(_ contractnode.BootstrapDNSWarp, p netapi.Proxy) (netapi.Proxy, error) {
		return NewBootstrapDNSWrap(p), nil
	})
	RegisterProtocol("network_split", func(config contractnode.NetworkSplit, p netapi.Proxy) (netapi.Proxy, error) {
		if config.TCP == nil && config.UDP == nil {
			return nil, errors.New("network split protocols are empty")
		}
		if (config.TCP != nil && config.TCP.Type == "network_split") || (config.UDP != nil && config.UDP.Type == "network_split") {
			return nil, errors.New("nested network split is not supported")
		}

		tcp := p
		if config.TCP != nil {
			var err error
			tcp, err = Wrap(*config.TCP, p)
			if err != nil {
				return nil, err
			}
		}
		udp := p
		if config.UDP != nil {
			var err error
			udp, err = Wrap(*config.UDP, p)
			if err != nil {
				if config.TCP != nil {
					_ = tcp.Close()
				}
				return nil, err
			}
		}
		provider, ok := tcp.(lightweight.DiagnosticProvider)
		if !ok {
			provider, _ = p.(lightweight.DiagnosticProvider)
		}
		return &networkSplit{tcp: tcp, udp: udp, Proxy: p, tcpDiagnostics: provider}, nil
	})
}

var _ netapi.Proxy = (*networkSplit)(nil)

type networkSplit struct {
	tcp netapi.Proxy
	udp netapi.Proxy
	netapi.Proxy
	tcpDiagnostics lightweight.DiagnosticProvider
}

func (n *networkSplit) StackDiagnostic(limit int) lightweight.StackDiagnostics {
	if n.tcpDiagnostics == nil {
		return lightweight.StackDiagnostics{}
	}
	return n.tcpDiagnostics.StackDiagnostic(limit)
}

func (n *networkSplit) Conn(ctx context.Context, addr netapi.Address) (net.Conn, error) {
	return n.tcp.Conn(ctx, addr)
}

func (n *networkSplit) PacketConn(ctx context.Context, addr netapi.Address) (net.PacketConn, error) {
	return n.udp.PacketConn(ctx, addr)
}

func (n *networkSplit) NodeExtraInfo() contractnode.NodeExtraInfo {
	provider, ok := n.Proxy.(interface {
		NodeExtraInfo() contractnode.NodeExtraInfo
	})
	if !ok {
		return contractnode.NodeExtraInfo{}
	}
	return provider.NodeExtraInfo()
}

func (n *networkSplit) AutoConnect(ctx context.Context) error {
	var err error
	for _, p := range []netapi.Proxy{n.tcp, n.udp, n.Proxy} {
		if c, ok := p.(netapi.AutoConnector); ok {
			err = errors.Join(err, c.AutoConnect(ctx))
		}
	}
	return err
}

func (n *networkSplit) Close() error {
	var err error
	if er := n.tcp.Close(); er != nil {
		err = errors.Join(err, er)
	}
	if er := n.udp.Close(); er != nil {
		err = errors.Join(err, er)
	}
	if er := n.Proxy.Close(); er != nil {
		err = errors.Join(err, er)
	}
	return err
}

func Dialer(p contractnode.Node) (r netapi.Proxy, err error) {
	r, _, err = DialerWithDiagnostics(p)
	return r, err
}

// DialerWithDiagnostics also retains the application-facing TCP stack
// provider. Later protocol wrappers may hide optional interfaces; keeping the
// provider separately preserves diagnostics without changing the dialer.
// Nested carrier stacks are not added to the same node's TCP counters.
func DialerWithDiagnostics(p contractnode.Node) (r netapi.Proxy, provider lightweight.DiagnosticProvider, err error) {
	if err := p.Validate(); err != nil {
		return nil, nil, err
	}
	r = zeroproxy
	for i, protocol := range p.Chain {
		r, err = Wrap(protocol, r)
		if err != nil {
			return nil, nil, fmt.Errorf("contract node %q chain[%d]: %w", p.ID, i, err)
		}
		if current, ok := r.(lightweight.DiagnosticProvider); ok {
			if split, ok := r.(*networkSplit); ok && split.tcpDiagnostics == nil && provider != split {
				split.tcpDiagnostics = provider
			}
			provider = current
		}
	}
	return r, provider, nil
}

func Wrap(protocol contractnode.Protocol, p netapi.Proxy) (netapi.Proxy, error) {
	if protocol.CredentialRef != "" {
		return nil, errors.New("unresolved outbound credential reference")
	}
	if err := protocol.Validate(); err != nil {
		return nil, err
	}
	if tcp := protocol.TCPOptions(); tcp != nil {
		if err := lightweight.ValidateConfig(lightweight.Config{Profile: lightweight.RemoteTunnel, CongestionControl: tcp.CongestionControl, LossRecovery: tcp.LossRecovery}); err != nil {
			return nil, err
		}
	}
	if fn, ok := protocols.Load(protocol.Type); ok {
		config, err := protocol.Variant()
		if err != nil {
			return nil, err
		}
		return fn(config, p)
	}
	return nil, fmt.Errorf("node protocol %q is not registered", protocol.Type)
}

var protocols syncmap.SyncMap[string, func(any, netapi.Proxy) (netapi.Proxy, error)]

func RegisterProtocol[T any](typ string, wrap func(T, netapi.Proxy) (netapi.Proxy, error)) {
	if typ == "" || wrap == nil {
		return
	}
	protocols.Store(typ, func(config any, p netapi.Proxy) (netapi.Proxy, error) {
		typed, ok := config.(*T)
		if !ok {
			return nil, fmt.Errorf("node protocol %q config type %T does not match registered type %s", typ, config, reflect.TypeFor[*T]())
		}
		return wrap(*typed, p)
	})
}

var zeroproxy = netapi.NewErrProxy(errors.New("bootstrap proxy"))

func IsZero(p netapi.Proxy) bool { return p == zeroproxy }

func SetBootstrap(p netapi.Proxy) {
	if p == nil {
		return
	}

	zeroproxy = p
}

type bootstrapDNSWrap struct {
	netapi.Proxy
}

func NewBootstrapDNSWrap(p netapi.Proxy) netapi.Proxy {
	return &bootstrapDNSWrap{Proxy: p}
}

func (b *bootstrapDNSWrap) Conn(ctx context.Context, addr netapi.Address) (net.Conn, error) {
	return b.Proxy.Conn(netapi.WithContext(ctx), addr)
}

func (b *bootstrapDNSWrap) PacketConn(ctx context.Context, addr netapi.Address) (net.PacketConn, error) {
	return b.Proxy.PacketConn(netapi.WithContext(ctx), addr)
}
