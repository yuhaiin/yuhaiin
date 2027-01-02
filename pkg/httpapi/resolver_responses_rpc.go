package httpapi

import (
	"context"
	"errors"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
)

func (a rpcAPI) responseRules(ctx context.Context, _ *emptyRequest) (*contract.ResponseRules, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver configuration is unavailable")
	}
	return pointer(a.services.ResolverConfig.ResponseRules(ctx))
}

func (a rpcAPI) saveResponseRules(ctx context.Context, request *contract.ResponseRules) (*contract.ResponseRules, error) {
	if err := request.Validate(); err != nil {
		return nil, badRequest(err)
	}
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver configuration is unavailable")
	}
	next, err := a.services.ResolverConfig.SaveResponseRules(ctx, *request)
	if errors.Is(err, contract.ErrInvalidResponseRule) {
		return nil, badRequest(err)
	}
	return new(next), err
}
