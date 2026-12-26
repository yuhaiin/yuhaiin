package iface

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestWatcherRereadsGatewaysOnlyAfterChanges(t *testing.T) {
	var (
		generation uint64
		watched    = true
		now        = time.Unix(1000, 0)
		readErr    error
		reads      int
		during     func()
	)
	w := NewWatcher()
	w.routeGeneration = func() (uint64, bool) { return generation, watched }
	w.now = func() time.Time { return now }
	w.readGateways = func() (map[int][2]netip.Addr, error) {
		reads++
		if during != nil {
			during()
		}
		return map[int][2]netip.Addr{1: {netip.AddrFrom4([4]byte{10, 0, 0, byte(reads)})}}, readErr
	}
	poll := func(step string, wantReads int) {
		t.Helper()
		gw := w.currentGateways()[1][0]
		if reads != wantReads || gw != netip.AddrFrom4([4]byte{10, 0, 0, byte(wantReads)}) {
			t.Fatalf("%s: %d reads, gateway %s; want %d reads", step, reads, gw, wantReads)
		}
	}

	poll("first", 1)
	now = now.Add(3 * time.Second)
	poll("unchanged", 1)
	generation++
	poll("route event", 2)
	poll("after the event", 2)
	now = now.Add(gatewayMaxAge)
	poll("max age", 3)

	during = func() { generation++; during = nil }
	generation++
	poll("event during the read", 4)
	poll("poll after that", 5)
	poll("settled", 5)

	readErr = errors.New("sysctl failed")
	generation++
	poll("failed read", 6)
	readErr = nil
	poll("retry", 7)
	poll("retried", 7)

	watched = false
	poll("monitor stopped", 8)
	poll("no monitor", 9)
}

func TestWatcherMatchesList(t *testing.T) {
	want, err := List()
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewWatcher().List()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("watcher lists %d interfaces, List %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Type != want[i].Type || got[i].Gateway != want[i].Gateway || got[i].GatewayV6 != want[i].GatewayV6 {
			t.Fatalf("watcher = %+v, List = %+v", got[i], want[i])
		}
	}
}
