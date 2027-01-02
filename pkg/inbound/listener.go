package inbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/processnet"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/platformvpn"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxyauth"
	"github.com/Asutorufa/yuhaiin/pkg/register"
)

func listen(config contract.Inbound, handler netapi.Handler, ranges [2]netip.Prefix, providers ...proxyauth.Provider) (result netapi.Accepter, resultErr error) {
	var deps listenDeps
	if len(providers) > 0 {
		deps.provider = providers[0]
	}
	return listenWith(config, handler, ranges, deps)
}

// listenDeps carries the runtime services some listeners need.
type listenDeps struct {
	provider           proxyauth.Provider
	hostLoopbackDialer processnet.HostLoopbackDialer
}

func listenWith(config contract.Inbound, handler netapi.Handler, ranges [2]netip.Prefix, deps listenDeps) (result netapi.Accepter, resultErr error) {
	provider := deps.provider
	var verifier func(string) proxyauth.Verifier
	var scope *proxyauth.Scope
	if err := config.Validate(); err != nil {
		return nil, err
	}
	defer func() {
		if scope != nil {
			if resultErr != nil {
				scope.Close()
			} else {
				result = &authenticatedAccepter{Accepter: result, scope: scope}
			}
		}
	}()
	if config.Authentication.EffectiveMode() != "legacy" {
		if provider == nil {
			return nil, errors.New("inbound user authentication requires the identity module")
		}
		scope = proxyauth.NewScope()
		verifier = func(protocol string) proxyauth.Verifier {
			return scope.Wrap(provider.Verifier(config.ID, protocol, config.Authentication.Users))
		}
	}
	if config.Authentication.EffectiveMode() == "users" {
		config.Protocol = withoutLegacyAuthentication(config.Protocol)
	}
	if !slices.Contains(Capabilities().Protocols, config.Protocol.Type) {
		return nil, fmt.Errorf("inbound protocol %q is not supported on %s", config.Protocol.Type, Capabilities().Platform)
	}

	// These outlive a configuration change, so the store manages them.
	switch config.Protocol.Type {
	case contract.ProtocolTun:
		if platformvpn.IsDevice(config.Protocol.Tun.Name) {
			return listenPlatformTun(config, handler, ranges)
		}
	case contract.ProtocolLANLink:
		return listenLANLink(config, handler)
	case contract.ProtocolSSH:
		return listenSSH(config, handler, ranges, deps.hostLoopbackDialer)
	}
	server := register.Server{Inbound: config, Handler: handler, FakeIPRanges: ranges, Verifier: verifier}
	if mschap, ok := provider.(proxyauth.MSCHAPv2Provider); ok && scope != nil {
		server.MSCHAPv2 = func() proxyauth.MSCHAPv2Verifier {
			return scope.WrapMSCHAPv2(mschap.MSCHAPv2Verifier(config.ID, config.Authentication.Users))
		}
	}
	if accepter, ok, err := register.StandaloneServer(server); ok {
		return accepter, err
	}

	lis, err := register.Listen(config)
	if err != nil {
		return nil, err
	}
	if binder, ok := lis.(interface{ Bind() error }); ok {
		if err := binder.Bind(); err != nil {
			closeIfNotNil(lis)
			return nil, fmt.Errorf("bind inbound listener: %w", err)
		}
	}
	var bindings []contract.RuntimeListener
	if bound, ok := lis.(interface{ BoundAddresses() []net.Addr }); ok {
		for _, address := range bound.BoundAddresses() {
			bindings = append(bindings, contract.RuntimeListener{Kind: address.Network(), Listen: address.String()})
		}
	}
	for _, transport := range config.Transports {
		wrapped, err := register.WrapListener(transport, lis)
		if err != nil {
			closeIfNotNil(lis)
			return nil, err
		}
		lis = wrapped
	}
	accepter, err := register.Serve(lis, server)
	if err != nil {
		closeIfNotNil(lis)
		return nil, err
	}
	if len(bindings) > 0 {
		return &boundAccepter{Accepter: accepter, bindings: bindings}, nil
	}
	return accepter, nil
}

type authenticatedAccepter struct {
	netapi.Accepter
	scope *proxyauth.Scope
}

func (s *authenticatedAccepter) Close() error { s.scope.Close(); return s.Accepter.Close() }
func (s *authenticatedAccepter) listenerBindings() []contract.RuntimeListener {
	if reporter, ok := s.Accepter.(interface {
		listenerBindings() []contract.RuntimeListener
	}); ok {
		return reporter.listenerBindings()
	}
	return nil
}

type boundAccepter struct {
	netapi.Accepter
	bindings []contract.RuntimeListener
}

func (s *boundAccepter) listenerBindings() []contract.RuntimeListener {
	return slices.Clone(s.bindings)
}

func closeIfNotNil(closer interface{ Close() error }) {
	if closer != nil {
		_ = closer.Close()
	}
}

type noopAccepter struct {
	netapi.EmptyInterface
	net.Listener
}

func (n noopAccepter) Close() error {
	if n.Listener != nil {
		return n.Listener.Close()
	}
	return nil
}

func (n noopAccepter) AcceptPacket() (*netapi.Packet, error) {
	return nil, context.Canceled
}

func init() {
	register.RegisterServer(contract.ProtocolReverseTCP, func(c contract.ReverseTCPProtocol, lis netapi.Listener, s register.Server) (netapi.Accepter, error) {
		return newReverseTCPServer(c.Target, lis, s.Handler)
	})
	register.RegisterServer(contract.ProtocolNone, func(_ contract.NoneProtocol, lis netapi.Listener, _ register.Server) (netapi.Accepter, error) {
		return noopAccepter{Listener: lis}, nil
	})
}
