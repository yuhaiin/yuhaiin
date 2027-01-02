package netapi

import (
	"context"
	"testing"
)

// BenchmarkContextLifecycle follows the metadata one flow records from the
// inbound to the finished dial.
func BenchmarkContextLifecycle(b *testing.B) {
	inbound := mustBenchAddr(b)
	b.Run("flow", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			c := WithContext(context.Background())
			c.SetInbound(inbound).SetInboundName("mixed").SetInboundID("inbound-id")
			c.SetProtocol("tls").SetTLSServerName("www.example.com").SetProcess("/usr/bin/curl", 1000, 1000)
			c.SetDomainString("www.example.com:443").SetIPString("192.0.2.1:443").SetComponent("dial")
			c.SetGeo("JP").SetMatchedRule("rule-id", "rule").SetSelector("selector-id", "selector")
			c.ConnOptions().SetRouteMode("proxy").Resolver().SetMode(ResolverModePreferIPv4)
			child := ForkContext(c)
			child.ConnOptions().SetBindInterface("eth0")
			c.AcceptDialResult(child)
		}
	})
	b.Run("minimal", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			c := WithContext(context.Background())
			c.SetInboundID("").SetGeo("").SetMatchedRule("", "").SetSelector("", "")
			c.AcceptDialResult(ForkContext(c))
		}
	})
	b.Run("resolver_options", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			c := WithContext(context.Background())
			_ = c.ConnOptions().Resolver().SetMode(ResolverModePreferIPv6).Opts(false)
		}
	})
}

func mustBenchAddr(b *testing.B) Address {
	addr, err := ParseAddress("tcp", "127.0.0.1:1080")
	if err != nil {
		b.Fatal(err)
	}
	return addr
}
