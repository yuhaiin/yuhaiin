package interfaces

import "testing"

func TestRouteGeneration(t *testing.T) {
	before, _ := RouteGeneration()
	stop := watchRoutes()
	opened, ok := RouteGeneration()
	if !ok || opened == before {
		t.Fatalf("watching: generation %d after %d, ok %v", opened, before, ok)
	}
	routesMayHaveChanged()
	if changed, ok := RouteGeneration(); !ok || changed == opened {
		t.Fatalf("route change: generation %d after %d, ok %v", changed, opened, ok)
	}
	other := watchRoutes()
	stop()
	if _, ok := RouteGeneration(); !ok {
		t.Fatal("a second watcher must keep the generation valid")
	}
	other()
	if _, ok := RouteGeneration(); ok {
		t.Fatal("generation valid without a watcher")
	}
}
