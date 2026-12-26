package route

import (
	"fmt"
	"testing"

	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

// BenchmarkMatchersMatch evaluates a flow against rules of one condition each.
func BenchmarkMatchersMatch(b *testing.B) {
	for _, count := range []int{10, 200} {
		rules := make([]contractroute.RouteRule, count)
		for i := range rules {
			rules[i] = contractroute.RouteRule{ID: fmt.Sprint(i), Name: fmt.Sprint(i), Mode: "direct", Rules: []contractroute.RuleExpr{
				{Type: "port", Port: &contractroute.PortExpr{Ports: fmt.Sprint(1000 + i)}},
			}}
		}
		matchers := newTestMatchers(b)
		if err := matchers.Update(rules...); err != nil {
			b.Fatal(err)
		}
		for name, port := range map[string]uint16{"first": 1000, "last": uint16(999 + count), "none": 443} {
			addr, err := netapi.ParseAddressPort("tcp", "192.0.2.1", port)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("rules=%d/%s", count, name), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					matchers.Match(netapi.WithContext(b.Context()), addr)
				}
			})
		}
	}
}

func BenchmarkNewPort(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		NewPort("1-65535")
	}
}
