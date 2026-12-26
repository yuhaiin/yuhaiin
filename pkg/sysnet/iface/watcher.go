package iface

import (
	"net/netip"
	"sync"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/dialer/interfaces"
)

// gatewayMaxAge bounds how long a missed route event can go unnoticed.
const gatewayMaxAge = time.Minute

// Watcher lists interfaces for a frequent poll. Reading gateways dumps the
// whole routing table (twice on macOS), so it keeps them until the network
// monitor reports a change. Without a monitor it behaves like List.
type Watcher struct {
	mu         sync.Mutex
	cached     bool
	generation uint64
	readAt     time.Time
	gateways   map[int][2]netip.Addr

	// Replaced by tests.
	routeGeneration func() (uint64, bool)
	readGateways    func() (map[int][2]netip.Addr, error)
	now             func() time.Time
}

func NewWatcher() *Watcher {
	return &Watcher{routeGeneration: interfaces.RouteGeneration, readGateways: platformGateways, now: time.Now}
}

// List is like the package's List, with gateways as of the last route change.
func (w *Watcher) List() ([]Info, error) { return list(w.currentGateways) }

func (w *Watcher) currentGateways() map[int][2]netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Before the read: a change during it leaves an old generation behind and
	// is read again next time.
	generation, watched := w.routeGeneration()
	now := w.now()
	if watched && w.cached && generation == w.generation && now.Sub(w.readAt) < gatewayMaxAge {
		return w.gateways
	}
	gateways, err := w.readGateways()
	// An incomplete result is retried on the next poll.
	w.cached = err == nil
	w.generation, w.readAt, w.gateways = generation, now, gateways
	return gateways
}
