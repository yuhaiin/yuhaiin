package fakeip

import (
	"fmt"
	"testing"
	"time"
)

// Existing domains stay in use while new ones arrive, so that a touch is always
// pending. Run with -benchtime=500x, see BenchmarkFakeIPNewDomain.
func BenchmarkFakeIPNewDomainPendingTouches(b *testing.B) {
	p, domains, _ := benchmarkFakeIPPool(b, 4096, 65535)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		p.touchDomain(domains[i%len(domains)], time.Now(), 0)
		if !p.GetFakeIPForDomain(fmt.Sprintf("new-%d.example", i)).IsValid() {
			b.Fatal("pool exhausted; run with -benchtime=500x")
		}
	}
}

func BenchmarkFakeIPListEntries(b *testing.B) {
	p, _, _ := benchmarkFakeIPPool(b, 49152, 65535)
	f := &FakeDNS{ipv4: p, ipv6: p}
	b.ReportAllocs()
	for b.Loop() {
		if _, total, err := f.ListEntries(b.Context(), 1, 25, ""); err != nil || total != 49152 {
			b.Fatal(total, err)
		}
	}
}
