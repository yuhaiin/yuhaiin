package admission

import (
	"testing"
	"time"
)

func BenchmarkGovernorSession(b *testing.B) {
	g := NewGovernor(Limits{MaxSessions: 65536}, nil)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		l, ok := g.AcquireSession()
		if !ok {
			b.Fatal("limit")
		}
		l.Release()
	}
}

func BenchmarkGovernorPacketAdmit(b *testing.B) {
	g := NewGovernor(Limits{PacketsPerSec: 1000000000, PacketBurst: 1024}, nil)
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		now = now.Add(time.Nanosecond)
		if !g.AdmitPacket(now) {
			b.Fatal("rate limit")
		}
	}
}

func BenchmarkGovernorParallelSession(b *testing.B) {
	g := NewGovernor(Limits{MaxSessions: 1 << 20}, nil)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			lease, ok := g.AcquireSession()
			if !ok {
				b.Fatal("session budget")
			}
			lease.Release()
		}
	})
}
