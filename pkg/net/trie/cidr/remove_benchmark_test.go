package cidr

import (
	"net/netip"
	"testing"
)

func BenchmarkCidrInsertRemove(b *testing.B) {
	for name, prefix := range map[string]string{"IPv4": "192.0.2.1/32", "IPv6": "2001:db8::1/128"} {
		b.Run(name, func(b *testing.B) {
			c := NewCidr[string]()
			p := netip.MustParsePrefix(prefix)
			b.ReportAllocs()
			for b.Loop() {
				c.InsertCIDR(p, "mark")
				c.RemoveCIDR(p)
			}
		})
	}
}
