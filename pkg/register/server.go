package register

import (
	"fmt"
	"net/netip"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxyauth"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
)

// Server is what an inbound server may need besides its own configuration.
type Server struct {
	Inbound contractinbound.Inbound
	Handler netapi.Handler
	// FakeIPRanges are the current FakeIP pools, which TUNs answer for.
	FakeIPRanges [2]netip.Prefix
	// Verifier and MSCHAPv2 authenticate managed users. They are nil for
	// inbounds without user authentication.
	Verifier func(protocol string) proxyauth.Verifier
	MSCHAPv2 func() proxyauth.MSCHAPv2Verifier
}

// Verify returns the verifier of managed users, or nil without them.
func (s Server) Verify(protocol string) proxyauth.Verifier {
	if s.Verifier == nil {
		return nil
	}
	return s.Verifier(protocol)
}

var (
	networks   syncmap.SyncMap[string, func(any) (netapi.Listener, error)]
	transports syncmap.SyncMap[string, func(any, netapi.Listener) (netapi.Listener, error)]
	listeners  syncmap.SyncMap[string, func(any) (netapi.Listener, error)]
	servers    syncmap.SyncMap[string, func(any, netapi.Listener, Server) (netapi.Accepter, error)]
	standalone syncmap.SyncMap[string, func(any, Server) (netapi.Accepter, error)]
)

// RegisterNetwork registers how an inbound network is opened.
func RegisterNetwork[T any](typ string, open func(T) (netapi.Listener, error)) {
	networks.Store(typ, func(config any) (netapi.Listener, error) {
		return open(*config.(*T))
	})
}

// RegisterTransport registers an inbound transport, which wraps a listener.
func RegisterTransport[T any](typ string, wrap func(T, netapi.Listener) (netapi.Listener, error)) {
	transports.Store(typ, func(config any, lis netapi.Listener) (netapi.Listener, error) {
		return wrap(*config.(*T), lis)
	})
}

// RegisterListener registers the listener that a protocol with its own address
// opens when the inbound has no network.
func RegisterListener[T any](typ string, open func(T) (netapi.Listener, error)) {
	listeners.Store(typ, func(config any) (netapi.Listener, error) {
		return open(*config.(*T))
	})
}

// RegisterServer registers a protocol served on the inbound's network and
// transports. The listener is nil without either.
func RegisterServer[T any](typ string, serve func(T, netapi.Listener, Server) (netapi.Accepter, error)) {
	servers.Store(typ, func(config any, lis netapi.Listener, s Server) (netapi.Accepter, error) {
		return serve(*config.(*T), lis, s)
	})
}

// RegisterStandaloneServer registers a protocol that opens its sockets itself.
// It must reject the networks and transports it does not support.
func RegisterStandaloneServer[T any](typ string, serve func(T, Server) (netapi.Accepter, error)) {
	standalone.Store(typ, func(config any, s Server) (netapi.Accepter, error) {
		return serve(*config.(*T), s)
	})
}

// StandaloneServer starts a protocol that opens its sockets itself. It reports
// false for all others.
func StandaloneServer(s Server) (netapi.Accepter, bool, error) {
	serve, ok := standalone.Load(s.Inbound.Protocol.Type)
	if !ok {
		return nil, false, nil
	}
	config, err := s.Inbound.Protocol.Variant()
	if err != nil {
		return nil, true, err
	}
	accepter, err := serve(config, s)
	if err != nil {
		return nil, true, err
	}
	return accepter, true, nil
}

// Listen opens the network of an inbound, before any transport. It returns nil
// when neither the network nor the protocol listens.
func Listen(inbound contractinbound.Inbound) (netapi.Listener, error) {
	if inbound.Network.Type == contractinbound.NetworkEmpty {
		open, ok := listeners.Load(inbound.Protocol.Type)
		if !ok {
			return nil, nil
		}
		config, err := inbound.Protocol.Variant()
		if err != nil {
			return nil, err
		}
		return open(config)
	}
	config, err := inbound.Network.Variant()
	if err != nil {
		return nil, err
	}
	open, ok := networks.Load(inbound.Network.Type)
	if !ok {
		return nil, fmt.Errorf("inbound network %q is not registered", inbound.Network.Type)
	}
	return open(config)
}

// WrapListener applies a transport. The normal transport changes nothing.
func WrapListener(transport contractinbound.Transport, lis netapi.Listener) (netapi.Listener, error) {
	config, err := transport.Variant()
	if err != nil {
		return nil, err
	}
	if transport.Type == contractinbound.TransportNormal {
		return lis, nil
	}
	wrap, ok := transports.Load(transport.Type)
	if !ok {
		return nil, fmt.Errorf("inbound transport %q is not registered", transport.Type)
	}
	return wrap(config, lis)
}

// Serve starts the protocol of an inbound on a listener.
func Serve(lis netapi.Listener, s Server) (netapi.Accepter, error) {
	config, err := s.Inbound.Protocol.Variant()
	if err != nil {
		return nil, err
	}
	serve, ok := servers.Load(s.Inbound.Protocol.Type)
	if !ok {
		return nil, fmt.Errorf("inbound protocol %q is not registered", s.Inbound.Protocol.Type)
	}
	return serve(config, lis, s)
}
