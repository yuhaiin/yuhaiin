package resolver

import (
	"testing"
	"time"

	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

// Creation publishes under the same lock as Delete, so a resolver being created
// can not reappear in the store after its configuration was removed.
func TestResolverCreationExcludesReload(t *testing.T) {
	r := NewResolver(netapi.NewErrProxy(nil))
	defer r.Close()
	r.Apply(contractresolver.Resolver{ID: "up", Type: "udp", Host: "192.0.2.1"})

	r.mu.Lock()
	created := make(chan struct{})
	go func() { defer close(created); _, _ = r.getResolver("up") }()
	select {
	case <-created:
		r.mu.Unlock()
		t.Fatal("resolver created while a reload was in progress")
	case <-time.After(50 * time.Millisecond):
	}
	r.mu.Unlock()
	<-created

	r.Delete("up")
	if _, ok := r.store.Load("up"); ok {
		t.Fatal("deleted resolver stayed in the store")
	}
}
