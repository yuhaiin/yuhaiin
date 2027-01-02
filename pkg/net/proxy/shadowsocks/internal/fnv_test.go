package internal

import (
	"hash/fnv"
	"testing"
)

func TestDoubleFNVMatchesStandardLibrary(t *testing.T) {
	for _, b := range [][]byte{nil, {0}, []byte("0123456789abcdef"), make([]byte, 64)} {
		hx, hy := fnv.New64(), fnv.New64a()
		_, _ = hx.Write(b)
		_, _ = hy.Write(b)
		if x, y := doubleFNV(b); x != hx.Sum64() || y != hy.Sum64() {
			t.Fatalf("%x: got %x/%x, want %x/%x", b, x, y, hx.Sum64(), hy.Sum64())
		}
	}
}

func BenchmarkBloomRingTest(b *testing.B) {
	r := NewBloomRing(10, 100000, 1e-6)
	salt := []byte("0123456789abcdef0123456789abcdef")
	b.ReportAllocs()
	for b.Loop() {
		r.Test(salt)
	}
}
