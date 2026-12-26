package server

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func TestStalledTCPClientIsReleased(t *testing.T) {
	for _, tt := range []struct {
		name string
		end  func(*dnsServer, context.CancelFunc)
	}{
		{"server close", func(d *dnsServer, _ context.CancelFunc) { d.cancel() }},
		{"request canceled", func(_ *dnsServer, cancel context.CancelFunc) { cancel() }},
		{"timeout", func(*dnsServer, context.CancelFunc) { time.Sleep(configuration.ResolverTimeout + time.Second) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := NewServer("", netapi.ErrorResolver(nil)).(*dnsServer)
				defer d.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				client, conn := net.Pipe()
				defer client.Close()
				done := make(chan error, 1)
				go func() { done <- d.DoStream(ctx, &netapi.DNSStreamRequest{Conn: conn}) }()
				if _, err := client.Write([]byte{0}); err != nil { // half a length prefix
					t.Fatal(err)
				}
				synctest.Wait()
				tt.end(d, cancel)
				synctest.Wait()
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("stalled query succeeded")
					}
				default:
					_ = client.Close()
					t.Fatal("stalled client still holds its connection")
				}
			})
		})
	}
}
