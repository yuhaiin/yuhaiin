package syncmap

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A failed creation hands the key to a waiter. Callers arriving afterwards must
// queue behind it instead of creating, and then discarding, a second value.
func TestLoadOrCreateAfterFailureCreatesOnce(t *testing.T) {
	for range 100 {
		var m SyncMap[int, *int]
		var calls, running, created atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 32 {
			wg.Go(func() {
				<-start
				if i >= 16 {
					time.Sleep(60 * time.Microsecond)
				}
				_, _, _ = m.LoadOrCreate(1, func() (*int, error) {
					n := calls.Add(1)
					if running.Add(1) != 1 {
						t.Error("concurrent creation for one key")
					}
					time.Sleep(50 * time.Microsecond)
					running.Add(-1)
					if n == 1 {
						return nil, errors.New("first creation fails")
					}
					created.Add(1)
					return new(int), nil
				})
			})
		}
		close(start)
		wg.Wait()
		if got := created.Load(); got != 1 {
			t.Fatalf("created %d values, want 1", got)
		}
		if len(m.single.store) != 0 {
			t.Fatal("per-key locks were retained")
		}
	}
}
