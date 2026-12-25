package httpapi

import (
	"context"
	"errors"

	contractsubscription "github.com/Asutorufa/yuhaiin/pkg/contract/subscription"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

func addSubscriptionRPCRoutes(handlers *handlerSet, services Services) {
	api := rpcAPI{services: services}
	addRPCRoute(handlers, endpointSubscriptionsGet, api.subscriptions)
	addRPCRoute(handlers, endpointSubscriptionsPut, api.saveSubscriptions)
	addRPCRoute(handlers, endpointSubscriptionsDelete, api.deleteSubscriptions)
	addRPCRoute(handlers, endpointSubscriptionsUpdate, api.updateSubscriptions)
	addRPCRoute(handlers, endpointShareFeeds, api.shareFeeds)
	addRPCRoute(handlers, endpointShareFeedCreate, api.createShareFeed)
	addRPCRoute(handlers, endpointShareFeedPut, api.updateShareFeed)
	addRPCRoute(handlers, endpointShareFeedDelete, api.deleteShareFeed)
	addRPCRoute(handlers, endpointShareFeedRotate, api.rotateShareFeed)
	addRPCRoute(handlers, endpointShareFeedPreview, api.previewShareFeed)
}

func (a rpcAPI) subscriptions(ctx context.Context, _ *emptyRequest) (*contractsubscription.LinkList, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	return pointer(a.services.Subscriptions.ListLinks(ctx))
}

func (a rpcAPI) saveSubscriptions(ctx context.Context, request *contractsubscription.LinkList) (*emptyResponse, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	if err := a.services.Subscriptions.SaveLinks(ctx, request.Items, 0); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) deleteSubscriptions(ctx context.Context, request *contractsubscription.LinkNames) (*emptyResponse, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	if err := a.services.Subscriptions.DeleteLinks(ctx, request.Names); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) updateSubscriptions(ctx context.Context, request *contractsubscription.LinkNames) (*emptyResponse, error) {
	if a.services.Subscribe == nil {
		return nil, unavailable("subscription controller is unavailable")
	}
	if err := a.services.Subscribe.Update(ctx, request.Names); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) shareFeeds(ctx context.Context, _ *emptyRequest) (*contractsubscription.ShareFeedList, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	return pointer(a.services.Subscriptions.ListShareFeeds(ctx))
}

func (a rpcAPI) createShareFeed(ctx context.Context, request *contractsubscription.ShareFeed) (*contractsubscription.ShareFeed, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	feed, err := a.services.Subscriptions.CreateShareFeed(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &feed, nil
}

func (a rpcAPI) updateShareFeed(ctx context.Context, request *contractsubscription.ShareFeed) (*contractsubscription.ShareFeed, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	feed, err := a.services.Subscriptions.UpdateShareFeed(ctx, *request)
	return shareFeedResult(feed, err)
}

func (a rpcAPI) deleteShareFeed(ctx context.Context, request *contractsubscription.ShareFeedID) (*emptyResponse, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	if err := a.services.Subscriptions.DeleteShareFeed(ctx, request.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, err
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) rotateShareFeed(ctx context.Context, request *contractsubscription.ShareFeedID) (*contractsubscription.ShareFeed, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	feed, err := a.services.Subscriptions.RotateShareFeedToken(ctx, request.ID)
	return shareFeedResult(feed, err)
}

func (a rpcAPI) previewShareFeed(ctx context.Context, request *contractsubscription.ShareFeedPreviewRequest) (*contractsubscription.ShareFeedPreview, error) {
	if a.services.Subscriptions == nil {
		return nil, unavailable("subscription store is unavailable")
	}
	preview, err := a.services.Subscriptions.PreviewShareFeed(ctx, request.Entries)
	if err != nil {
		return nil, badRequest(err)
	}
	return &preview, nil
}

func shareFeedResult(feed contractsubscription.ShareFeed, err error) (*contractsubscription.ShareFeed, error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, notFound(err)
	case err != nil:
		return nil, badRequest(err)
	}
	return &feed, nil
}
