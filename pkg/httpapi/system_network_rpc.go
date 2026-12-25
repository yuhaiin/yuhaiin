package httpapi

import (
	"context"

	contractsysnet "github.com/Asutorufa/yuhaiin/pkg/contract/sysnet"
)

// SystemNetworkController is the System Network Manager. The saved
// configuration and runtime status are separate resources: a successful save
// can still report an apply failure in its status.
type SystemNetworkController interface {
	Config(context.Context) (contractsysnet.Config, error)
	Save(context.Context, contractsysnet.Config) (contractsysnet.SaveResult, error)
	Status() contractsysnet.Status
	Interfaces(context.Context) (contractsysnet.Interfaces, error)
	Preview(context.Context, contractsysnet.Config) contractsysnet.Preview
	SystemRoutes(context.Context) contractsysnet.SystemRoutes
	// OutboundRouting is the read-only state of Socket Protection and
	// Egress Selection for Yuhaiin's own sockets.
	OutboundRouting(context.Context) contractsysnet.OutboundRouting
}

func addSystemNetworkRPCRoutes(handlers *handlerSet, services Services) {
	api := rpcAPI{services: services}
	addRPCRoute(handlers, endpointSystemNetworkConfigGet, api.systemNetworkConfig)
	addRPCRoute(handlers, endpointSystemNetworkConfigPut, api.saveSystemNetwork)
	addRPCRoute(handlers, endpointSystemNetworkStatus, api.systemNetworkStatus)
	addRPCRoute(handlers, endpointSystemNetworkInterfaces, api.systemNetworkInterfaces)
	addRPCRoute(handlers, endpointSystemNetworkPreview, api.previewSystemNetwork)
	addRPCRoute(handlers, endpointSystemNetworkRoutes, api.systemNetworkRoutes)
	addRPCRoute(handlers, endpointSystemNetworkOutbound, api.systemNetworkOutbound)
	addRPCRoute(handlers, endpointSystemNetworkProtection, api.networkProtection)
	addRPCRoute(handlers, endpointSystemNetworkProtectionPut, api.saveNetworkProtection)
	addRPCRoute(handlers, endpointSystemNetworkProtectionRules, api.networkProtectionRules)
}

// NetworkProtectionController is the kill switch. Its status is read from
// the operating system on every call; the settings are kept by the
// privileged protection service, not in Yuhaiin's configuration.
type NetworkProtectionController interface {
	Status(context.Context) contractsysnet.ProtectionStatus
	Save(context.Context, contractsysnet.ProtectionSettings) (contractsysnet.ProtectionStatus, error)
	// Rules is a read-only view of the packet filter rules.
	Rules(context.Context) contractsysnet.ProtectionRules
}

func (a rpcAPI) networkProtectionRules(ctx context.Context, _ *emptyRequest) (*contractsysnet.ProtectionRules, error) {
	if a.services.NetworkProtection == nil {
		return nil, unavailable("Network Protection is unavailable")
	}
	rules := a.services.NetworkProtection.Rules(ctx)
	return &rules, nil
}

func (a rpcAPI) networkProtection(ctx context.Context, _ *emptyRequest) (*contractsysnet.ProtectionStatus, error) {
	if a.services.NetworkProtection == nil {
		return nil, unavailable("Network Protection is unavailable")
	}
	status := a.services.NetworkProtection.Status(ctx)
	return &status, nil
}

func (a rpcAPI) saveNetworkProtection(ctx context.Context, request *contractsysnet.ProtectionSettings) (*contractsysnet.ProtectionStatus, error) {
	if a.services.NetworkProtection == nil {
		return nil, unavailable("Network Protection is unavailable")
	}
	status, err := a.services.NetworkProtection.Save(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &status, nil
}

func (a rpcAPI) systemNetwork() (SystemNetworkController, error) {
	if a.services.SystemNetwork == nil {
		return nil, unavailable("System Network is unavailable")
	}
	return a.services.SystemNetwork, nil
}

func (a rpcAPI) systemNetworkConfig(ctx context.Context, _ *emptyRequest) (*contractsysnet.Config, error) {
	m, err := a.systemNetwork()
	if err != nil {
		return nil, err
	}
	config, err := m.Config(ctx)
	if err != nil {
		return nil, unavailable(err.Error())
	}
	return &config, nil
}

func (a rpcAPI) saveSystemNetwork(ctx context.Context, request *contractsysnet.Config) (*contractsysnet.SaveResult, error) {
	m, err := a.systemNetwork()
	if err != nil {
		return nil, err
	}
	result, err := m.Save(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &result, nil
}

func (a rpcAPI) systemNetworkStatus(_ context.Context, _ *emptyRequest) (*contractsysnet.Status, error) {
	m, err := a.systemNetwork()
	if err != nil {
		return nil, err
	}
	status := m.Status()
	return &status, nil
}

func (a rpcAPI) systemNetworkInterfaces(ctx context.Context, _ *emptyRequest) (*contractsysnet.Interfaces, error) {
	m, err := a.systemNetwork()
	if err != nil {
		return nil, err
	}
	list, err := m.Interfaces(ctx)
	if err != nil {
		return nil, unavailable(err.Error())
	}
	return &list, nil
}

func (a rpcAPI) previewSystemNetwork(ctx context.Context, request *contractsysnet.Config) (*contractsysnet.Preview, error) {
	m, err := a.systemNetwork()
	if err != nil {
		return nil, err
	}
	preview := m.Preview(ctx, *request)
	return &preview, nil
}

func (a rpcAPI) systemNetworkRoutes(ctx context.Context, _ *emptyRequest) (*contractsysnet.SystemRoutes, error) {
	m, err := a.systemNetwork()
	if err != nil {
		return nil, err
	}
	routes := m.SystemRoutes(ctx)
	return &routes, nil
}

func (a rpcAPI) systemNetworkOutbound(ctx context.Context, _ *emptyRequest) (*contractsysnet.OutboundRouting, error) {
	m, err := a.systemNetwork()
	if err != nil {
		return nil, err
	}
	status := m.OutboundRouting(ctx)
	return &status, nil
}
