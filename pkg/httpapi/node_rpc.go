package httpapi

import (
	"context"
	"errors"
	"strings"

	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	runtimenode "github.com/Asutorufa/yuhaiin/pkg/node"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

func addNodeRPCRoutes(handlers *handlerSet, services Services) {
	api := rpcAPI{services: services}
	addRPCRoute(handlers, endpointNodesGet, api.nodes)
	addRPCRoute(handlers, endpointNodesGroups, api.nodeGroups)
	addRPCRoute(handlers, endpointNodesPost, api.saveNode)
	addRPCRoute(handlers, endpointNodesImportPreview, api.previewNodeImport)
	addRPCRoute(handlers, endpointNodesImportCommit, api.commitNodeImport)
	addRPCRoute(handlers, endpointNodesSelected, api.selectedNodes)
	addRPCRoute(handlers, endpointNodesSelect, api.selectNodes)
	addRPCRoute(handlers, endpointNodePeerTunnelPeers, api.peerTunnelPeers)
	addRPCRoute(handlers, endpointNodesActive, api.activeNodes)
	addRPCRoute(handlers, endpointNodeStatuses, api.nodeStatuses)
	addRPCRoute(handlers, endpointNodeGet, api.node)
	addRPCRoute(handlers, endpointNodePut, api.saveNode)
	addRPCRoute(handlers, endpointNodeDelete, api.deleteNode)
	addRPCRoute(handlers, endpointNodeUse, api.useNode)
	addRPCRoute(handlers, endpointNodeLatency, api.nodeLatency)
	addRPCRoute(handlers, endpointNodeSpeed, api.nodeSpeed)
	addRPCRoute(handlers, endpointNodeClose, api.closeNode)
	addRPCRoute(handlers, endpointNodeExtraInfo, api.nodeExtraInfo)
}

type nodeStatusRequest struct {
	IDs []string `json:"ids"`
}

func (a rpcAPI) nodeStatuses(ctx context.Context, request *nodeStatusRequest) (*struct {
	Items []contractnode.RuntimeStatus `json:"items"`
}, error) {
	provider, ok := a.services.Node.(interface {
		Statuses(context.Context, []string) ([]contractnode.RuntimeStatus, error)
	})
	if !ok {
		return nil, unavailable("outbound observability is unavailable")
	}
	if len(request.IDs) > 100 {
		return nil, badRequest(errors.New("at most 100 node IDs are permitted"))
	}
	items, err := provider.Statuses(ctx, request.IDs)
	if err != nil {
		return nil, err
	}
	return &struct {
		Items []contractnode.RuntimeStatus `json:"items"`
	}{Items: items}, nil
}

func (a rpcAPI) previewNodeImport(_ context.Context, request *contractnode.ImportRequest) (*contractnode.ImportPreview, error) {
	preview, err := runtimenode.PreviewImport(*request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &preview, nil
}

func addResolverRPCRoutes(handlers *handlerSet, services Services) {
	api := rpcAPI{services: services}
	addRPCRoute(handlers, endpointResolversGet, api.resolvers)
	addRPCRoute(handlers, endpointResolversPost, api.saveResolver)
	addRPCRoute(handlers, endpointResolverGet, api.resolver)
	addRPCRoute(handlers, endpointResolverPut, api.saveResolver)
	addRPCRoute(handlers, endpointHostEntries, api.hostEntries)
	addRPCRoute(handlers, endpointHostEntryGet, api.hostEntry)
	addRPCRoute(handlers, endpointHostEntryPost, api.createHostEntry)
	addRPCRoute(handlers, endpointHostEntryPut, api.saveHostEntry)
	addRPCRoute(handlers, endpointHostEntryDelete, api.deleteHostEntry)
	addRPCRoute(handlers, endpointResolverTest, api.testResolver)
	addRPCRoute(handlers, endpointResolverQueryTypes, api.resolverQueryTypes)
	addRPCRoute(handlers, endpointResolverDelete, api.deleteResolver)
	addRPCRoute(handlers, endpointResolverCacheGet, api.resolverCache)
	addRPCRoute(handlers, endpointResolverCacheDelete, api.clearResolverCache)
}

type nodeListRequest struct {
	listRequest
	Group       string `json:"group"`
	EnabledOnly bool   `json:"enabled_only"`
}

type nodeGroupsResponse struct {
	Items []store.NodeGroupSummary `json:"items"`
}

// A group selection must never fetch and decode the entire node database.
func (a rpcAPI) nodeGroups(ctx context.Context, _ *emptyRequest) (*nodeGroupsResponse, error) {
	if a.services.Nodes == nil {
		return nil, unavailable("node store is unavailable")
	}
	groups, err := a.services.Nodes.Groups(ctx)
	if err != nil {
		return nil, err
	}
	return &nodeGroupsResponse{Items: groups}, nil
}

func (a rpcAPI) nodes(ctx context.Context, request *nodeListRequest) (*listResponse[contractnode.Node], error) {
	if a.services.Nodes == nil {
		return nil, unavailable("node store is unavailable")
	}
	page, size := max(request.Page, 1), request.PageSize
	if size <= 0 {
		size = 100
	}
	size = min(size, 100)
	items, total, err := a.services.Nodes.ListPage(ctx, request.Group, request.Query, request.EnabledOnly, page, size)
	if err != nil {
		return nil, err
	}
	return &listResponse[contractnode.Node]{Items: items, Page: pageInfo{Page: page, PageSize: size, Total: total}}, nil
}

func (a rpcAPI) saveNode(ctx context.Context, request *contractnode.Node) (*contractnode.Node, error) {
	if a.services.Node == nil {
		return nil, unavailable("node controller is unavailable")
	}
	value, err := a.services.Node.Save(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}
func (a rpcAPI) selectedNodes(ctx context.Context, _ *emptyRequest) (*contractnode.Selection, error) {
	if a.services.Node == nil {
		return nil, unavailable("node controller is unavailable")
	}
	return pointer(a.services.Node.Selected(ctx))
}

func (a rpcAPI) selectNodes(ctx context.Context, request *contractnode.SelectionRequest) (*emptyResponse, error) {
	if a.services.Node == nil {
		return nil, unavailable("node controller is unavailable")
	}
	if err := a.services.Node.Select(ctx, *request); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}
func (a rpcAPI) activeNodes(ctx context.Context, _ *emptyRequest) (*struct {
	Items []contractnode.Node `json:"items"`
}, error) {
	if a.services.Node == nil {
		return nil, unavailable("node controller is unavailable")
	}
	items, err := a.services.Node.Active(ctx)
	return &struct {
		Items []contractnode.Node `json:"items"`
	}{Items: items}, err
}
func (a rpcAPI) node(ctx context.Context, request *idRequest) (*contractnode.Node, error) {
	if a.services.Nodes == nil {
		return nil, unavailable("node store is unavailable")
	}
	value, err := a.services.Nodes.Get(ctx, request.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, &rpcError{status: 404, code: "not_found", message: err.Error()}
	}
	if err != nil {
		return nil, err
	}
	return &value, nil
}
func (a rpcAPI) deleteNode(ctx context.Context, request *idRequest) (*emptyResponse, error) {
	if a.services.Node == nil && a.services.Nodes == nil {
		return nil, unavailable("node service is unavailable")
	}
	if a.services.Node != nil {
		if err := a.services.Node.Remove(ctx, request.ID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, notFound(err)
			}
			return nil, err
		}
		return &emptyResponse{}, nil
	}
	if err := a.services.Nodes.Delete(ctx, request.ID); err != nil {
		return nil, err
	}
	return &emptyResponse{}, nil
}
func (a rpcAPI) useNode(ctx context.Context, request *idRequest) (*emptyResponse, error) {
	if a.services.Node == nil {
		return nil, unavailable("node controller is unavailable")
	}
	if err := a.services.Node.Use(ctx, request.ID); err != nil {
		return nil, &rpcError{status: 404, code: "not_found", message: err.Error()}
	}
	return &emptyResponse{}, nil
}

type latencyRequest struct {
	ID string `json:"id"`
	contractnode.LatencyRequest
}

func (a rpcAPI) nodeLatency(ctx context.Context, request *latencyRequest) (*contractnode.LatencyResponse, error) {
	if a.services.Node == nil {
		return nil, unavailable("node controller is unavailable")
	}
	value, err := a.services.Node.Latency(ctx, request.ID, request.LatencyRequest)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}
func (a rpcAPI) closeNode(ctx context.Context, request *idRequest) (*emptyResponse, error) {
	if a.services.Node == nil {
		return nil, unavailable("node controller is unavailable")
	}
	if err := a.services.Node.CloseNode(ctx, request.ID); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) peerTunnelPeers(ctx context.Context, request *listRequest) (*contractnode.PeerTunnelPeers, error) {
	provider, ok := a.services.Node.(interface {
		PeerTunnelPeers(context.Context, int) (contractnode.PeerTunnelPeers, error)
	})
	if !ok {
		return nil, unavailable("peer tunnel discovery is unavailable")
	}
	peers, err := provider.PeerTunnelPeers(ctx, request.Page)
	if err != nil {
		return nil, err
	}
	return &peers, nil
}

func (a rpcAPI) nodeExtraInfo(ctx context.Context, request *idRequest) (*contractnode.NodeExtraInfo, error) {
	if a.services.Node == nil {
		return nil, unavailable("node controller is unavailable")
	}
	info, err := a.services.Node.ExtraInfo(ctx, request.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(errors.New("node is not active or has no runtime extra information"))
	}
	if err != nil {
		return nil, err
	}
	return &info, nil
}

func (a rpcAPI) resolvers(ctx context.Context, request *listRequest) (*listResponse[contractresolver.Resolver], error) {
	if a.services.Resolvers == nil {
		return nil, unavailable("resolver store is unavailable")
	}
	items, err := a.services.Resolvers.List(ctx)
	if err != nil {
		return nil, err
	}
	if query := strings.TrimSpace(request.Query); query != "" {
		items = filterResolvers(items, query)
	}
	return pageResponse(items, request), nil
}
func (a rpcAPI) saveResolver(ctx context.Context, request *contractresolver.Resolver) (*contractresolver.Resolver, error) {
	if a.services.Resolver == nil {
		return nil, unavailable("resolver controller is unavailable")
	}
	value, err := a.services.Resolver.Save(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}
func (a rpcAPI) resolver(ctx context.Context, request *idRequest) (*contractresolver.Resolver, error) {
	if a.services.Resolvers == nil {
		return nil, unavailable("resolver store is unavailable")
	}
	value, err := a.services.Resolvers.Get(ctx, request.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, &rpcError{status: 404, code: "not_found", message: err.Error()}
	}
	if err != nil {
		return nil, err
	}
	return &value, nil
}
func (a rpcAPI) deleteResolver(ctx context.Context, request *idRequest) (*emptyResponse, error) {
	if a.services.Resolver == nil && a.services.Resolvers == nil {
		return nil, unavailable("resolver service is unavailable")
	}
	removed := false
	if a.services.Resolver != nil {
		if err := a.services.Resolver.Remove(ctx, request.ID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, notFound(err)
			}
			return nil, err
		}
		removed = true
	}
	if a.services.Resolvers != nil {
		if err := a.services.Resolvers.Delete(ctx, request.ID); err != nil {
			if !removed || !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
		}
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) resolverCache(ctx context.Context, _ *emptyRequest) (*contractresolver.DNSCacheList, error) {
	if a.services.ResolverCache == nil {
		return nil, unavailable("resolver cache controller is unavailable")
	}
	return pointer(a.services.ResolverCache.Cache(ctx))
}

type resolverCacheDeleteRequest struct {
	Resolver string `json:"resolver"`
	Domain   string `json:"domain"`
}

func (a rpcAPI) clearResolverCache(ctx context.Context, request *resolverCacheDeleteRequest) (*contractresolver.DNSCacheClearResponse, error) {
	if a.services.ResolverCache == nil {
		return nil, unavailable("resolver cache controller is unavailable")
	}
	if strings.TrimSpace(request.Resolver) == "" {
		return nil, badRequest(errors.New("resolver is empty"))
	}
	if strings.TrimSpace(request.Domain) == "" {
		return nil, badRequest(errors.New("domain is empty"))
	}
	value, err := a.services.ResolverCache.ClearCache(ctx, request.Resolver, request.Domain)
	if errors.Is(err, contractresolver.ErrDNSCacheNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

type nodeSpeedRequest struct {
	ID string `json:"id"`
	contractnode.SpeedTestRequest
}

func (a rpcAPI) nodeSpeed(ctx context.Context, request *nodeSpeedRequest) (*contractnode.ThroughputMeasurement, error) {
	provider, ok := a.services.Node.(interface {
		Speed(context.Context, string, contractnode.SpeedTestRequest) (contractnode.ThroughputMeasurement, error)
	})
	if !ok {
		return nil, unavailable("node speed measurement is unavailable")
	}
	result, err := provider.Speed(ctx, request.ID, request.SpeedTestRequest)
	if err != nil {
		return nil, badRequest(err)
	}
	return &result, nil
}
