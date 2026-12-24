package ssh

import (
	"context"
	"net"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestSSHPQMode(t *testing.T) {
	const hybrid, classical = gossh.KeyExchangeMLKEM768X25519, gossh.KeyExchangeCurve25519
	for _, tt := range []struct{ mode, server, want string }{
		{"", "", hybrid},
		{"prefer", classical, classical},
		{"require", "", hybrid},
		{"require", classical, ""},
	} {
		t.Run(tt.mode+" "+tt.server, func(t *testing.T) {
			_, host := newTestSigner(t)
			config := &gossh.ServerConfig{NoClientAuth: true}
			config.AddHostKey(host)
			if tt.server != "" {
				config.KeyExchanges = []string{tt.server}
			}
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = lis.Close() })
			negotiated := make(chan string, 1)
			go func() {
				raw, err := lis.Accept()
				if err != nil {
					return
				}
				defer raw.Close()
				conn, channels, requests, err := gossh.NewServerConn(raw, config)
				if err != nil {
					negotiated <- ""
					return
				}
				defer conn.Close()
				negotiated <- conn.Conn.(gossh.AlgorithmsConnMetadata).Algorithms().KeyExchange
				go gossh.DiscardRequests(requests)
				for channel := range channels {
					_ = channel.Reject(gossh.Prohibited, "test")
				}
			}()
			c := configForTest(gossh.FingerprintSHA256(host.PublicKey()))
			c.PQMode = tt.mode
			client, err := NewClient(c, &testUpstream{addr: lis.Addr().String()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if conn, err := client.Conn(ctx, testTarget(t)); err == nil {
				_ = conn.Close()
			}
			if got := <-negotiated; got != tt.want {
				t.Fatalf("key exchange = %q, want %q", got, tt.want)
			}
		})
	}
}
