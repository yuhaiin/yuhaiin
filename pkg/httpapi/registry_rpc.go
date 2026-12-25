package httpapi

import (
	"context"
	"errors"

	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

func addRegistryRPCRoutes(handlers *handlerSet, services Services) {
	api := rpcAPI{services: services}
	addRPCRoute(handlers, endpointRouteRegistriesGet, api.routeRegistries)
	addRPCRoute(handlers, endpointRouteRegistriesPost, api.createRouteRegistry)
	addRPCRoute(handlers, endpointRouteRegistryPut, api.saveRouteRegistry)
	addRPCRoute(handlers, endpointRouteRegistryDelete, api.deleteRouteRegistry)
	addRPCRoute(handlers, endpointRouteRegistryCatalogs, api.routeRegistryCatalogs)
}

func (a rpcAPI) routeRegistries(ctx context.Context, _ *emptyRequest) (*contractroute.RegistryList, error) {
	if a.services.RouteRegistries == nil {
		return nil, unavailable("route registry store is unavailable")
	}
	return pointer(a.services.RouteRegistries.ListRegistries(ctx))
}

func (a rpcAPI) createRouteRegistry(ctx context.Context, request *contractroute.Registry) (*contractroute.Registry, error) {
	if a.services.RouteRegistries == nil {
		return nil, unavailable("route registry store is unavailable")
	}
	value, err := a.services.RouteRegistries.SaveRegistry(ctx, *request, 0)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

type routeRegistrySaveRequest struct {
	ID string `json:"id"`
	contractroute.Registry
}

func (a rpcAPI) saveRouteRegistry(ctx context.Context, request *routeRegistrySaveRequest) (*contractroute.Registry, error) {
	if a.services.RouteRegistries == nil {
		return nil, unavailable("route registry store is unavailable")
	}
	request.Registry.ID = request.ID
	value, err := a.services.RouteRegistries.SaveRegistry(ctx, request.Registry, 0)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) deleteRouteRegistry(ctx context.Context, request *idRequest) (*emptyResponse, error) {
	if a.services.RouteRegistries == nil {
		return nil, unavailable("route registry store is unavailable")
	}
	if err := a.services.RouteRegistries.DeleteRegistry(ctx, request.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

type routeRegistryCatalogRequest struct {
	Refresh bool `json:"refresh"`
}

func (a rpcAPI) routeRegistryCatalogs(ctx context.Context, request *routeRegistryCatalogRequest) (*contractroute.RegistryCatalogList, error) {
	if a.services.RegistryCatalogs == nil {
		return nil, unavailable("route registry catalog service is unavailable")
	}
	return pointer(a.services.RegistryCatalogs.Catalogs(ctx, request.Refresh))
}
