package disk

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
)

func BenchmarkSearchDomain(b *testing.B) {
	const count = 100_000
	var rules []rule
	hits, misses := make([]string, count), make([]string, count)
	for i := range count {
		site := fmt.Sprintf("site%d.%s", i, []string{"com", "cn", "net", "org", "co.uk", "com.cn"}[i%6])
		rules = append(rules, rule{"*." + site, "suffix"}, rule{"api." + site, "exact"}, rule{"www." + site, "suffix"})
		hits[i], misses[i] = "www."+site, "www.missing-"+site
	}
	index := build(b, rules)
	run := func(name string, matches int, query func(int) string) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				if got := index.SearchDomain(query(i % count)); len(got) != matches {
					b.Fatalf("Search = %v", got)
				}
			}
		})
	}
	run("one list", 1, func(i int) string { return hits[i] })
	run("two lists", 2, func(i int) string { return "api." + hits[i][4:] })
	run("miss", 0, func(i int) string { return misses[i] })
}

func BenchmarkSearchAddr(b *testing.B) {
	const count = 100_000
	for _, family := range []string{"IPv4", "IPv6"} {
		b.Run(family, func(b *testing.B) {
			var rules []rule
			addrs := make([]netip.Addr, count)
			for i := range addrs {
				spread := uint32(i) * 2654435761
				if family == "IPv4" {
					var data [4]byte
					binary.BigEndian.PutUint32(data[:], spread)
					addrs[i] = netip.AddrFrom4(data)
				} else {
					data := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
					binary.BigEndian.PutUint32(data[4:], spread)
					addrs[i] = netip.AddrFrom16(data)
				}
				rules = append(rules, rule{addrs[i].String(), "list"})
			}
			index := build(b, rules)
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				if got := index.SearchAddr(addrs[i%count]); len(got) != 1 {
					b.Fatalf("Search = %v", got)
				}
			}
		})
	}
}
