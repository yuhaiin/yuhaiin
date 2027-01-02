package httpapi

import (
	"context"
	"errors"
	"strings"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/net/trafficcontrol"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

type listRequest struct {
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
	Query    string `json:"query"`
}

type idRequest struct {
	ID string `json:"id"`
}

func addInboundRPCRoutes(handlers *handlerSet, services Services) {
	api := rpcAPI{services: services}
	addRPCRoute(handlers, endpointInboundConfigGet, api.inboundConfig)
	addRPCRoute(handlers, endpointTrafficControlGet, api.trafficControl)
	addRPCRoute(handlers, endpointTrafficControlStatus, api.trafficControlStatus)
	addRPCRoute(handlers, endpointTrafficControlPut, api.saveTrafficControl)
	addRPCRoute(handlers, endpointInboundConfigPut, api.saveInboundConfig)
	addRPCRoute(handlers, endpointInboundsGet, api.inbounds)
	addRPCRoute(handlers, endpointInboundCapabilities, api.inboundCapabilities)
	addRPCRoute(handlers, endpointInboundStatuses, api.inboundStatuses)
	addRPCRoute(handlers, endpointLANLinkInvite, api.createLANLinkInvitation)
	addRPCRoute(handlers, endpointLANLinkRevoke, api.revokeLANLinkClient)
	addRPCRoute(handlers, endpointLANLinkClients, api.lanLinkClients)
	addRPCRoute(handlers, endpointLANLinkAction, api.updateLANLinkClient)
	addRPCRoute(handlers, endpointLANLinkNetworks, api.lanLinkNetworks)
	addRPCRoute(handlers, endpointInboundEvents, api.inboundEvents)
	addRPCRoute(handlers, endpointInboundRetry, api.retryInbound)
	addRPCRoute(handlers, endpointInboundsPost, api.createInbound)
	addRPCRoute(handlers, endpointInboundGet, api.inbound)
	addRPCRoute(handlers, endpointInboundPut, api.saveInbound)
	addRPCRoute(handlers, endpointInboundDelete, api.deleteInbound)
}

type lanLinkController interface {
	CreateLANLinkInvitation(context.Context, contractinbound.LANLinkInvitationRequest) (contractinbound.LANLinkInvitationResponse, error)
	RevokeLANLinkClient(context.Context, contractinbound.LANLinkClientRequest) error
	LANLinkClients(context.Context, string) (contractinbound.LANLinkClients, error)
	UpdateLANLinkClient(context.Context, contractinbound.LANLinkClientAction) error
	LANLinkNetworks(context.Context) contractinbound.LANLinkNetworks
}

func (a rpcAPI) lanLinkClients(ctx context.Context, request *idRequest) (*contractinbound.LANLinkClients, error) {
	controller, ok := a.services.Inbounds.(lanLinkController)
	if !ok {
		return nil, unavailable("LAN Link is unavailable")
	}
	value, err := controller.LANLinkClients(ctx, request.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) updateLANLinkClient(ctx context.Context, request *contractinbound.LANLinkClientAction) (*emptyResponse, error) {
	controller, ok := a.services.Inbounds.(lanLinkController)
	if !ok {
		return nil, unavailable("LAN Link is unavailable")
	}
	if err := controller.UpdateLANLinkClient(ctx, *request); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) lanLinkNetworks(ctx context.Context, _ *emptyRequest) (*contractinbound.LANLinkNetworks, error) {
	controller, ok := a.services.Inbounds.(lanLinkController)
	if !ok {
		return nil, unavailable("LAN Link is unavailable")
	}
	value := controller.LANLinkNetworks(ctx)
	return &value, nil
}

func (a rpcAPI) createLANLinkInvitation(ctx context.Context, request *contractinbound.LANLinkInvitationRequest) (*contractinbound.LANLinkInvitationResponse, error) {
	controller, ok := a.services.Inbounds.(lanLinkController)
	if !ok {
		return nil, unavailable("LAN Link is unavailable")
	}
	// The invitation holds the credential of a client that it creates.
	if c, managed := secret.FromContext(ctx); managed && (!c.Reveal || !c.Manage) {
		return nil, badRequest(secret.ErrManage)
	}
	value, err := controller.CreateLANLinkInvitation(ctx, *request)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) revokeLANLinkClient(ctx context.Context, request *contractinbound.LANLinkClientRequest) (*emptyResponse, error) {
	controller, ok := a.services.Inbounds.(lanLinkController)
	if !ok {
		return nil, unavailable("LAN Link is unavailable")
	}
	if err := controller.RevokeLANLinkClient(ctx, *request); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

type trafficControlStatusReader interface {
	TrafficControlStatus() trafficcontrol.Status
}

func (a rpcAPI) trafficControlStatus(_ context.Context, _ *emptyRequest) (*trafficcontrol.Status, error) {
	reader, ok := a.services.Inbounds.(trafficControlStatusReader)
	if !ok {
		return nil, unavailable("traffic control diagnostics are unavailable")
	}
	status := reader.TrafficControlStatus()
	return &status, nil
}

type trafficControlStore interface {
	TrafficControl(context.Context) (trafficcontrol.Config, error)
	SaveTrafficControl(context.Context, trafficcontrol.Config) error
}

func (a rpcAPI) trafficControl(ctx context.Context, _ *emptyRequest) (*trafficcontrol.Config, error) {
	backend, ok := a.services.Inbounds.(trafficControlStore)
	if !ok {
		return nil, unavailable("traffic control is unavailable")
	}
	cfg, err := backend.TrafficControl(ctx)
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}
func (a rpcAPI) saveTrafficControl(ctx context.Context, cfg *trafficcontrol.Config) (*trafficcontrol.Config, error) {
	backend, ok := a.services.Inbounds.(trafficControlStore)
	if !ok {
		return nil, unavailable("traffic control is unavailable")
	}
	if err := backend.SaveTrafficControl(ctx, *cfg); err != nil {
		return nil, badRequest(err)
	}
	return cfg, nil
}

func (a rpcAPI) inboundCapabilities(ctx context.Context, _ *emptyRequest) (*contractinbound.Capabilities, error) {
	return new(inbound.CapabilitiesWithEnvironment(ctx)), nil
}

func (a rpcAPI) inboundConfig(ctx context.Context, _ *emptyRequest) (*inboundConfig, error) {
	if a.services.Inbounds == nil {
		return nil, unavailable("inbound store is unavailable")
	}
	config, err := a.services.Inbounds.Settings(ctx)
	if err == nil {
		value := inboundConfigFromStore(config)
		return &value, nil
	}
	value := defaultInboundConfig()
	if err := a.services.Inbounds.SaveSettings(ctx, inboundConfigToStore(value)); err != nil {
		return &value, nil
	}
	return &value, nil
}

func (a rpcAPI) saveInboundConfig(ctx context.Context, request *inboundConfig) (*inboundConfig, error) {
	if a.services.Inbounds == nil {
		return nil, unavailable("inbound store is unavailable")
	}
	if err := a.services.Inbounds.SaveSettings(ctx, inboundConfigToStore(*request)); err != nil {
		return nil, badRequest(err)
	}
	return request, nil
}

func (a rpcAPI) inbounds(ctx context.Context, request *listRequest) (*listResponse[contractinbound.Inbound], error) {
	if a.services.Inbounds == nil {
		return nil, unavailable("inbound store is unavailable")
	}
	items, err := a.services.Inbounds.List(ctx)
	if err != nil {
		return nil, err
	}
	if query := strings.TrimSpace(request.Query); query != "" {
		items = filterInbounds(items, query)
	}
	return pageResponse(items, request), nil
}

func (a rpcAPI) createInbound(ctx context.Context, request *contractinbound.Inbound) (*contractinbound.Inbound, error) {
	if a.services.Inbounds == nil {
		return nil, unavailable("inbound store is unavailable")
	}
	if strings.TrimSpace(request.ID) == "" {
		return nil, badRequest(errors.New("inbound id is empty"))
	}
	if err := a.services.Inbounds.Save(ctx, *request, 0); err != nil {
		return nil, badRequest(err)
	}
	return pointer(a.services.Inbounds.Get(ctx, request.ID))
}

func (a rpcAPI) inbound(ctx context.Context, request *idRequest) (*contractinbound.Inbound, error) {
	if a.services.Inbounds == nil {
		return nil, unavailable("inbound store is unavailable")
	}
	value, err := a.services.Inbounds.Get(ctx, request.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, &rpcError{status: 404, code: "not_found", message: err.Error()}
	}
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func (a rpcAPI) saveInbound(ctx context.Context, request *contractinbound.Inbound) (*contractinbound.Inbound, error) {
	if a.services.Inbounds == nil {
		return nil, unavailable("inbound store is unavailable")
	}
	if err := a.services.Inbounds.Save(ctx, *request, 0); err != nil {
		return nil, badRequest(err)
	}
	return pointer(a.services.Inbounds.Get(ctx, request.ID))
}

func (a rpcAPI) deleteInbound(ctx context.Context, request *idRequest) (*emptyResponse, error) {
	if a.services.Inbounds == nil {
		return nil, unavailable("inbound store is unavailable")
	}
	if err := a.services.Inbounds.Delete(ctx, request.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, &rpcError{status: 404, code: "not_found", message: err.Error()}
		}
		return nil, err
	}
	return &emptyResponse{}, nil
}

func pageResponse[T any](items []T, request *listRequest) *listResponse[T] {
	page := max(request.Page, 1)
	pageSize := max(request.PageSize, 0)
	total := len(items)
	return &listResponse[T]{Items: paginate(items, page, pageSize), Page: pageInfo{Page: page, PageSize: pageSize, Total: total}}
}

// Runtime reads come from the listener owner, rather than inferring health from saved configuration.
type inboundRuntimeController interface {
	Statuses(context.Context) ([]contractinbound.RuntimeStatus, error)
	Events(context.Context, string) ([]contractinbound.RuntimeEvent, error)
	Retry(context.Context, string) error
}

func (a rpcAPI) inboundStatuses(ctx context.Context, _ *emptyRequest) (*listResponse[contractinbound.RuntimeStatus], error) {
	runtime, ok := a.services.Inbounds.(inboundRuntimeController)
	if !ok {
		return nil, unavailable("inbound runtime is unavailable")
	}
	items, err := runtime.Statuses(ctx)
	if err != nil {
		return nil, err
	}
	return &listResponse[contractinbound.RuntimeStatus]{Items: items}, nil
}

func (a rpcAPI) inboundEvents(ctx context.Context, req *idRequest) (*listResponse[contractinbound.RuntimeEvent], error) {
	runtime, ok := a.services.Inbounds.(inboundRuntimeController)
	if !ok {
		return nil, unavailable("inbound runtime is unavailable")
	}
	items, err := runtime.Events(ctx, req.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, err
	}
	return &listResponse[contractinbound.RuntimeEvent]{Items: items}, nil
}

func (a rpcAPI) retryInbound(ctx context.Context, req *idRequest) (*emptyResponse, error) {
	runtime, ok := a.services.Inbounds.(inboundRuntimeController)
	if !ok {
		return nil, unavailable("inbound runtime is unavailable")
	}
	if err := runtime.Retry(ctx, req.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}
