package fq

import (
	"testing"
	"time"
)

func BenchmarkFairQueuePushPop(b *testing.B) {
	for _, flows := range []int{1, 16, 256} {
		b.Run("flows="+itoa(flows), func(b *testing.B) {
			q := NewFairQueue[int](FairConfig{MaxPackets: 4096, MaxBytes: 16 << 20, Quantum: 1514})
			now := time.Now()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if !q.Push(uint64(i%flows), 1400, i, now) {
					b.Fatal("capacity")
				}
				_, ok, drops := q.Pop(now)
				if !ok || len(drops) != 0 {
					b.Fatal("dequeue")
				}
			}
		})
	}
}

func BenchmarkFairQueueSaturated(b *testing.B) {
	for _, flows := range []int{8, 128, 512} {
		b.Run("flows="+itoa(flows), func(b *testing.B) {
			const packets = 1024
			q := NewFairQueue[int](FairConfig{MaxPackets: packets, MaxBytes: packets * 1500, Quantum: 1514})
			now := time.Now()
			for i := range packets {
				if !q.Push(uint64(i%flows), 1400, i, now) {
					b.Fatal("preload")
				}
			}
			b.ReportAllocs()
			b.SetBytes(1400)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, ok, drops := q.Pop(now)
				if !ok || len(drops) != 0 {
					b.Fatal("dequeue")
				}
				if !q.Push(uint64(i%flows), 1400, i, now) {
					b.Fatal("enqueue")
				}
			}
		})
	}
}

func BenchmarkGroupedFairQueueSparse(b *testing.B) {
	q := NewGroupedFairQueue[int](FairConfig{MaxPackets: 1024, MaxBytes: 4 << 20})
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		if !q.Push(1, 1, 1400, 1, now, 1) {
			b.Fatal("push")
		}
		if _, ok, drops := q.Pop(now); !ok || len(drops) != 0 {
			b.Fatal("pop")
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	p := len(b)
	for n > 0 {
		p--
		b[p] = byte(n%10) + '0'
		n /= 10
	}
	return string(b[p:])
}
