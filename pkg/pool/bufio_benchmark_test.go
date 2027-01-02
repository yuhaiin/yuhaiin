package pool

import (
	"strings"
	"testing"
)

func BenchmarkBufioReader(b *testing.B) {
	r := strings.NewReader("")
	for name, size := range map[string]int{"8": 8, "4096": 4096} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				PutBufioReader(GetBufioReader(r, size))
			}
		})
	}
}
