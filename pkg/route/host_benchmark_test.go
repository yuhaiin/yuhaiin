package route

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"iter"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func benchmarkHostRules(kind string, count int) iter.Seq[string] {
	return func(yield func(string) bool) {
		for i := range count {
			var rule string
			switch spread := uint32(i) * 2654435761; kind {
			case "domain":
				rule = fmt.Sprintf("host%d.group%d.example%d.com", i, i%100, spread%50_000)
			case "IPv4":
				var data [4]byte
				binary.BigEndian.PutUint32(data[:], spread)
				rule = netip.AddrFrom4(data).String()
			case "IPv6":
				data := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
				binary.BigEndian.PutUint32(data[4:], spread)
				rule = netip.AddrFrom16(data).String()
			}
			if !yield(rule) {
				return
			}
		}
	}
}

func heapInUse() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

// BenchmarkHostMatcherBuild covers everything a reload pays for: parsing rules,
// building the disk index, and making it searchable. The peak includes garbage
// that has not been collected yet and is sampled, so it is only approximate.
func BenchmarkHostMatcherBuild(b *testing.B) {
	for _, kind := range []string{"domain", "IPv4", "IPv6"} {
		for _, count := range []int{100_000, 1_000_000} {
			b.Run(fmt.Sprintf("%s/rules=%d", kind, count), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					b.StopTimer()
					dir := b.TempDir()
					runtime.GC()
					before := heapInUse()
					var peak atomic.Uint64
					stop, stopped := make(chan struct{}), make(chan struct{})
					go func() {
						defer close(stopped)
						for ticker := time.NewTicker(5 * time.Millisecond); ; {
							select {
							case <-stop:
								return
							case <-ticker.C:
								peak.Store(max(peak.Load(), heapInUse()))
							}
						}
					}()
					b.StartTimer()

					matcher := newHostTrie(dir, true)
					if err := matcher.Add(benchmarkHostRules(kind, count), "route-list"); err != nil {
						b.Fatal(err)
					}
					if err := matcher.Optimize(); err != nil {
						b.Fatal(err)
					}

					b.StopTimer()
					close(stop)
					<-stopped
					runtime.GC()
					retained := heapInUse()
					var size int64
					if err := filepath.WalkDir(dir, func(_ string, entry fs.DirEntry, err error) error {
						if err != nil || entry.IsDir() {
							return err
						}
						info, err := entry.Info()
						size += info.Size()
						return err
					}); err != nil {
						b.Fatal(err)
					}
					b.ReportMetric(float64(size)/float64(count), "disk-B/rule")
					b.ReportMetric(float64(max(peak.Load(), before)-before)/(1<<20), "peak-heap-MB")
					b.ReportMetric(float64(max(retained, before)-before)/(1<<10), "retained-heap-KB")
					if err := matcher.Close(); err != nil {
						b.Fatal(err)
					}
					b.StartTimer()
				}
			})
		}
	}
}

// BenchmarkHostMatcherSearch is the lookup routing performs per connection.
func BenchmarkHostMatcherSearch(b *testing.B) {
	const count = 100_000
	for _, kind := range []string{"domain", "IPv4", "IPv6"} {
		b.Run(kind, func(b *testing.B) {
			matcher := newHostTrie(b.TempDir(), true)
			defer matcher.Close()
			if err := matcher.Add(benchmarkHostRules(kind, count), "route-list"); err != nil {
				b.Fatal(err)
			}
			if err := matcher.Optimize(); err != nil {
				b.Fatal(err)
			}
			var queries []netapi.Address
			for host := range benchmarkHostRules(kind, count) {
				query, err := netapi.ParseAddressPort("tcp", host, 443)
				if err != nil {
					b.Fatal(err)
				}
				queries = append(queries, query)
			}
			lists := &Lists{hostTrie: matcher}
			ctx := b.Context()
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				// A stride keeps consecutive lookups apart in the index.
				if got := lists.SearchHost(ctx, queries[i*7919%count]); len(got) != 1 {
					b.Fatalf("Search = %v", got)
				}
			}
		})
	}
}
