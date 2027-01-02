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

// LANLinkController manages the clients of LAN Link inbounds.
type LANLinkController interface {
	CreateLANLinkInvitation(context.Context, contractinbound.LANLinkInvitationRequest) (contractinbound.LANLinkInvitationResponse, error)
	RevokeLANLinkClient(context.Context, contractinbound.LANLinkClientRequest) error
	LANLinkClients(context.Context, string) (contractinbound.LANLinkClients, error)
	UpdateLANLinkClient(context.Context, contractinbound.LANLinkClientAction) error
	LANLinkNetworks(context.Context) contractinbound.LANLinkNetworks
}

func (a rpcAPI) lanLinkClients(ctx context.Context, request *idRequest) (*contractinbound.LANLinkClients, error) {
	if a.services.LANLink == nil {
		return nil, unavailable("LAN Link is unavailable")
	}
	value, err := a.services.LANLink.LANLinkClients(ctx, request.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) updateLANLinkClient(ctx context.Context, request *contractinbound.LANLinkClientAction) (*emptyResponse, error) {
	if a.services.LANLink == nil {
		return nil, unavailable("LAN Link is unavailable")
	}
	if err := a.services.LANLink.UpdateLANLinkClient(ctx, *request); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) lanLinkNetworks(ctx context.Context, _ *emptyRequest) (*contractinbound.LANLinkNetworks, error) {
	if a.services.LANLink == nil {
		return nil, unavailable("LAN Link is unavailable")
	}
	value := a.services.LANLink.LANLinkNetworks(ctx)
	return &value, nil
}

func (a rpcAPI) createLANLinkInvitation(ctx context.Context, request *contractinbound.LANLinkInvitationRequest) (*contractinbound.LANLinkInvitationResponse, error) {
	if a.services.LANLink == nil {
		return nil, unavailable("LAN Link is unavailable")
	}
	// The invitation holds the credential of a client that it creates.
	if c, managed := secret.FromContext(ctx); managed && (!c.Reveal || !c.Manage) {
		return nil, badRequest(secret.ErrManage)
	}
	value, err := a.services.LANLink.CreateLANLinkInvitation(ctx, *request)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) revokeLANLinkClient(ctx context.Context, request *contractinbound.LANLinkClientRequest) (*emptyResponse, error) {
	if a.services.LANLink == nil {
		return nil, unavailable("LAN Link is unavailable")
	}
	if err := a.services.LANLink.RevokeLANLinkClient(ctx, *request); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

// TrafficControlController owns the shared traffic control configuration.
type TrafficControlController interface {
	TrafficControlStatus() trafficcontrol.Status
	TrafficControl(context.Context) (trafficcontrol.Config, error)
	SaveTrafficControl(context.Context, trafficcontrol.Config) error
}

func (a rpcAPI) trafficControlStatus(_ context.Context, _ *emptyRequest) (*trafficcontrol.Status, error) {
	if a.services.TrafficControl == nil {
		return nil, unavailable("traffic control diagnostics are unavailable")
	}
	status := a.services.TrafficControl.TrafficControlStatus()
	return &status, nil
}

func (a rpcAPI) trafficControl(ctx context.Context, _ *emptyRequest) (*trafficcontrol.Config, error) {
	if a.services.TrafficControl == nil {
		return nil, unavailable("traffic control is unavailable")
	}
	cfg, err := a.services.TrafficControl.TrafficControl(ctx)
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}
func (a rpcAPI) saveTrafficControl(ctx context.Context, cfg *trafficcontrol.Config) (*trafficcontrol.Config, error) {
	if a.services.TrafficControl == nil {
		return nil, unavailable("traffic control is unavailable")
	}
	if err := a.services.TrafficControl.SaveTrafficControl(ctx, *cfg); err != nil {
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

// InboundRuntimeController reads come from the listener owner, rather than inferring health from saved configuration.
type InboundRuntimeController interface {
	Statuses(context.Context) ([]contractinbound.RuntimeStatus, error)
	Events(context.Context, string) ([]contractinbound.RuntimeEvent, error)
	Retry(context.Context, string) error
}

func (a rpcAPI) inboundStatuses(ctx context.Context, _ *emptyRequest) (*listResponse[contractinbound.RuntimeStatus], error) {
	if a.services.InboundRuntime == nil {
		return nil, unavailable("inbound runtime is unavailable")
	}
	items, err := a.services.InboundRuntime.Statuses(ctx)
	if err != nil {
		return nil, err
	}
	return &listResponse[contractinbound.RuntimeStatus]{Items: items}, nil
}

func (a rpcAPI) inboundEvents(ctx context.Context, req *idRequest) (*listResponse[contractinbound.RuntimeEvent], error) {
	if a.services.InboundRuntime == nil {
		return nil, unavailable("inbound runtime is unavailable")
	}
	items, err := a.services.InboundRuntime.Events(ctx, req.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, err
	}
	return &listResponse[contractinbound.RuntimeEvent]{Items: items}, nil
}

func (a rpcAPI) retryInbound(ctx context.Context, req *idRequest) (*emptyResponse, error) {
	if a.services.InboundRuntime == nil {
		return nil, unavailable("inbound runtime is unavailable")
	}
	if err := a.services.InboundRuntime.Retry(ctx, req.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}
