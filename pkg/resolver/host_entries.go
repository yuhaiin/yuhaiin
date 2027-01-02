package resolver

import (
	"context"
	"errors"
	"fmt"
	"time"

	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func (r *ResolverCtr) hostEntries() (contractresolver.HostEntries, error) {
	if r != nil {
		if store, ok := r.config.(contractresolver.HostEntries); ok {
			return store, nil
		}
	}
	return nil, errors.New("host entry store is unavailable")
}

func (r *ResolverCtr) ListHostEntries(ctx context.Context, page, size int, query string) ([]contractresolver.HostEntry, int, error) {
	store, err := r.hostEntries()
	if err != nil {
		return nil, 0, err
	}
	return store.ListHostEntries(ctx, page, size, query)
}

func (r *ResolverCtr) HostEntry(ctx context.Context, host string) (contractresolver.HostEntry, error) {
	store, err := r.hostEntries()
	if err != nil {
		return contractresolver.HostEntry{}, err
	}
	return store.HostEntry(ctx, host)
}

func (r *ResolverCtr) SaveHostEntry(ctx context.Context, item contractresolver.HostEntry, create bool) (contractresolver.HostEntry, error) {
	store, err := r.hostEntries()
	if err != nil {
		return item, err
	}
	if err := item.Validate(); err != nil {
		return item, err
	}
	for _, addr := range []string{item.Host, item.Target} {
		if _, err := netapi.ParseAddress("", addr); err != nil {
			return item, fmt.Errorf("%w: address %q: %v", contractresolver.ErrInvalidHostEntry, addr, err)
		}
	}
	r.hostsMu.Lock()
	defer r.hostsMu.Unlock()
	saved, err := store.SaveHostEntry(ctx, item, create)
	if err != nil {
		return item, err
	}
	return saved, r.reloadHosts(ctx)
}

func (r *ResolverCtr) DeleteHostEntry(ctx context.Context, host string) error {
	store, err := r.hostEntries()
	if err != nil {
		return err
	}
	r.hostsMu.Lock()
	defer r.hostsMu.Unlock()
	if err := store.DeleteHostEntry(ctx, host); err != nil {
		return err
	}
	return r.reloadHosts(ctx)
}

func (r *ResolverCtr) reloadHosts(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	// Only activation needs the full runtime index. Directory RPCs never load it.
	snapshot, err := r.config.Hosts(ctx)
	if err != nil {
		return fmt.Errorf("host mapping saved, but runtime reload failed: %w", err)
	}
	if r.hosts != nil {
		r.hosts.Apply(snapshot.Hosts)
	}
	return nil
}
