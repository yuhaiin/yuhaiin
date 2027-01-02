package nat

import (
	"context"
	"net"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxyauth"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

type discardPacketConn struct {
	net.PacketConn
	sent chan struct{}
}

func (c *discardPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.sent <- struct{}{}
	return len(b), nil
}

type discardProxy struct {
	netapi.EmptyDispatch
	conn net.PacketConn
}

func (p discardProxy) Conn(context.Context, netapi.Address) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (p discardProxy) Ping(context.Context, netapi.Address) (uint64, error) { return 0, nil }
func (p discardProxy) Close() error                                         { return nil }
func (p discardProxy) PacketConn(context.Context, netapi.Address) (net.PacketConn, error) {
	return p.conn, nil
}

// BenchmarkTableWrite sends the packets of an existing flow through the table
// and its sender.
func BenchmarkTableWrite(b *testing.B) {
	for _, test := range []struct {
		name     string
		identity *proxyauth.Identity
	}{{"anonymous", nil}, {"authenticated", &proxyauth.Identity{CredentialID: "credential", Context: b.Context()}}} {
		b.Run(test.name, func(b *testing.B) {
			raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			conn := &discardPacketConn{PacketConn: raw, sent: make(chan struct{}, 1)}
			table := NewTable(nil, discardProxy{conn: conn})
			b.Cleanup(func() { _ = table.Close() })
			src := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
			dst, err := netapi.ParseAddressPort("udp", "198.51.100.1", 443)
			if err != nil {
				b.Fatal(err)
			}
			pkt := netapi.NewPacket(src, dst, pool.Clone(make([]byte, 1200)), netapi.WriteBackFunc(func(p []byte, _ net.Addr) (int, error) { return len(p), nil }))
			pkt.Identity = test.identity
			b.ReportAllocs()
			for b.Loop() {
				if err := table.Write(b.Context(), pkt); err != nil {
					b.Fatal(err)
				}
				<-conn.sent
			}
		})
	}
}
