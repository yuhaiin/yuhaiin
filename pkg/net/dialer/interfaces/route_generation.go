package interfaces

import "sync/atomic"

var routeWatch struct {
	generation atomic.Uint64
	watchers   atomic.Int32
}

// RouteGeneration changes whenever default routes may have changed, so a caller
// that polls can keep what it read from the routing table while the generation
// is the same. Read it before the routing table. ok is false while no monitor
// watches the routing table (always on platforms that do not report changes
// here): then nothing may be kept.
func RouteGeneration() (generation uint64, ok bool) {
	return routeWatch.generation.Load(), routeWatch.watchers.Load() > 0
}

func routesMayHaveChanged() { routeWatch.generation.Add(1) }

// watchRoutes marks the routing table as watched until stop is called. Changes
// before this point were not seen, so it starts a new generation.
func watchRoutes() (stop func()) {
	routesMayHaveChanged()
	routeWatch.watchers.Add(1)
	return func() { routeWatch.watchers.Add(-1) }
}
