package lru

import (
	"testing"
	"time"
)

func BenchmarkSyncLruUpdate(b *testing.B) {
	cache := NewSyncLru(WithCapacity[string, string](1000))
	b.ReportAllocs()
	for b.Loop() {
		cache.AddWithTimeout("key", "value", time.Minute)
	}
}
