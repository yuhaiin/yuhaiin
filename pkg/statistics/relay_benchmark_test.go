package statistics

import (
	"io"
	"net"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/relay"
	"github.com/Asutorufa/yuhaiin/pkg/net/trafficcontrol"

	contractconnection "github.com/Asutorufa/yuhaiin/pkg/contract/connection"
)

type endlessConn struct {
	net.Conn
	left int
}

func (c *endlessConn) Read(b []byte) (int, error) {
	if c.left == 0 {
		return 0, io.EOF
	}
	c.left--
	return min(len(b), 1400), nil
}
func (c *endlessConn) Write(b []byte) (int, error) { return len(b), nil }
func (c *endlessConn) Close() error                { return nil }

// BenchmarkCountedShapedCopy measures the wrappers' cost of one chunk from an
// inbound stream to a counted outbound one while traffic control is disabled.
func BenchmarkCountedShapedCopy(b *testing.B) {
	quietRelayBenchmarkLogs(b)
	raw, peer := net.Pipe()
	defer peer.Close()
	_, out := countedTestConn(b, &endlessConn{Conn: raw})
	defer out.Close()
	manager := trafficcontrol.NewManager()
	ctx := netapi.WithContext(b.Context())
	source := &endlessConn{Conn: raw, left: b.N}
	in := trafficcontrol.WrapConn(ctx, source, func() trafficcontrol.Policy {
		rule, _ := ctx.MatchedRule()
		return manager.Resolve("inbound", rule)
	})
	b.ReportAllocs()
	b.ResetTimer()
	if _, err := relay.Copy(out, in); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkTotalCacheBothDirections(b *testing.B) {
	c := newSQLiteTotalCache(nil, nil)
	defer c.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range b.N {
			c.notSyncUpload.Add(1)
		}
	}()
	for range b.N {
		c.notSyncDownload.Add(1)
	}
	<-done
}

func BenchmarkTelemetryDimensions(b *testing.B) {
	info := contractconnection.Connection{InboundName: "in", Source: "192.0.2.1:1234", Addr: "example.com:443", NodeName: "node", Process: "curl", Geo: "JP", Network: contractconnection.NetworkType{ConnType: "tcp"}}
	b.ReportAllocs()
	for b.Loop() {
		dimensionsForConnection(info)
	}
}
