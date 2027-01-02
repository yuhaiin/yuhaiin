package httpapi

import (
	"context"
	"errors"

	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

type hostRequest struct {
	Host string `json:"host"`
}

func (a rpcAPI) hostEntries(ctx context.Context, request *listRequest) (*listResponse[contractresolver.HostEntry], error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver configuration is unavailable")
	}
	page := max(1, request.Page)
	size := request.PageSize
	if size <= 0 {
		size = 25
	}
	size = min(100, size)
	items, total, err := a.services.ResolverConfig.ListHostEntries(ctx, page, size, request.Query)
	if err != nil {
		return nil, err
	}
	return &listResponse[contractresolver.HostEntry]{Items: items, Page: pageInfo{Page: page, PageSize: size, Total: total}}, nil
}

func (a rpcAPI) hostEntry(ctx context.Context, request *hostRequest) (*contractresolver.HostEntry, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver configuration is unavailable")
	}
	item, err := a.services.ResolverConfig.HostEntry(ctx, request.Host)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	return new(item), err
}

func (a rpcAPI) createHostEntry(ctx context.Context, request *contractresolver.HostEntry) (*contractresolver.HostEntry, error) {
	return a.writeHostEntry(ctx, request, true)
}

func (a rpcAPI) saveHostEntry(ctx context.Context, request *contractresolver.HostEntry) (*contractresolver.HostEntry, error) {
	return a.writeHostEntry(ctx, request, false)
}

func (a rpcAPI) writeHostEntry(ctx context.Context, request *contractresolver.HostEntry, create bool) (*contractresolver.HostEntry, error) {
	if err := request.Validate(); err != nil {
		return nil, badRequest(err)
	}
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver configuration is unavailable")
	}
	item, err := a.services.ResolverConfig.SaveHostEntry(ctx, *request, create)
	if errors.Is(err, contractresolver.ErrInvalidHostEntry) {
		return nil, badRequest(err)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	return new(item), err
}

func (a rpcAPI) deleteHostEntry(ctx context.Context, request *hostRequest) (*emptyResponse, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver configuration is unavailable")
	}
	err := a.services.ResolverConfig.DeleteHostEntry(ctx, request.Host)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	return &emptyResponse{}, err
}
