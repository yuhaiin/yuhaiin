package resolver

import (
	"context"
	"errors"
	"fmt"
	"strings"

	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
)

type Controller struct {
	resolver *ResolverCtr
}

func NewController(resolver *ResolverCtr) Controller {
	return Controller{resolver: resolver}
}

func (c Controller) Save(ctx context.Context, resolver contractresolver.Resolver) (contractresolver.Resolver, error) {
	if c.resolver == nil {
		return contractresolver.Resolver{}, errors.New("resolver controller is unavailable")
	}
	return c.resolver.Save(ctx, resolver)
}

func (c Controller) Remove(ctx context.Context, id string) error {
	if c.resolver == nil {
		return errors.New("resolver controller is unavailable")
	}
	return c.resolver.Remove(ctx, id)
}

func (c Controller) Cache(context.Context) (contractresolver.DNSCacheList, error) {
	if c.resolver == nil || c.resolver.r == nil {
		return contractresolver.DNSCacheList{}, errors.New("resolver cache controller is unavailable")
	}
	return c.resolver.r.DNSCache(), nil
}

func (c Controller) ClearCache(_ context.Context, resolverID, domain string) (contractresolver.DNSCacheClearResponse, error) {
	if c.resolver == nil || c.resolver.r == nil {
		return contractresolver.DNSCacheClearResponse{}, errors.New("resolver cache controller is unavailable")
	}
	if strings.TrimSpace(resolverID) == "" {
		return contractresolver.DNSCacheClearResponse{}, errors.New("resolver is empty")
	}
	if err := validateDNSCacheDomain(domain); err != nil {
		return contractresolver.DNSCacheClearResponse{}, err
	}
	removed, err := c.resolver.r.ClearDNSCache(resolverID, domain)
	if err != nil {
		return contractresolver.DNSCacheClearResponse{}, fmt.Errorf("clear resolver cache failed: %w", err)
	}
	return contractresolver.DNSCacheClearResponse{Removed: removed}, nil
}

type ConfigController struct {
	resolver *ResolverCtr
}

func NewConfigController(resolver *ResolverCtr) ConfigController {
	return ConfigController{resolver: resolver}
}

func (c ConfigController) Hosts(ctx context.Context) (contractresolver.Hosts, error) {
	if c.resolver == nil {
		return contractresolver.Hosts{}, errors.New("resolver controller is unavailable")
	}
	return c.resolver.Hosts(ctx)
}

func (c ConfigController) SaveHosts(ctx context.Context, hosts contractresolver.Hosts) (contractresolver.Hosts, error) {
	if c.resolver == nil {
		return contractresolver.Hosts{}, errors.New("resolver controller is unavailable")
	}
	return c.resolver.SaveHosts(ctx, hosts)
}

func (c ConfigController) FakeDNS(ctx context.Context) (contractresolver.FakeDNS, error) {
	if c.resolver == nil {
		return contractresolver.FakeDNS{}, errors.New("resolver controller is unavailable")
	}
	return c.resolver.FakeDNS(ctx)
}

func (c ConfigController) SaveFakeDNS(ctx context.Context, config contractresolver.FakeDNS) (contractresolver.FakeDNS, error) {
	if c.resolver == nil {
		return contractresolver.FakeDNS{}, errors.New("resolver controller is unavailable")
	}
	return c.resolver.SaveFakeDNS(ctx, config)
}

func (c ConfigController) Server(ctx context.Context) (contractresolver.Server, error) {
	if c.resolver == nil {
		return contractresolver.Server{}, errors.New("resolver controller is unavailable")
	}
	return c.resolver.Server(ctx)
}

func (c ConfigController) SaveServer(ctx context.Context, server contractresolver.Server) (contractresolver.Server, error) {
	if c.resolver == nil {
		return contractresolver.Server{}, errors.New("resolver controller is unavailable")
	}
	return c.resolver.SaveServer(ctx, server)
}
