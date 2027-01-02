//go:build linux && !android

package sshserver

import (
	"net"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestSSHServerKeyExchanges(t *testing.T) {
	for _, kex := range []string{gossh.KeyExchangeMLKEM768X25519, gossh.KeyExchangeCurve25519} {
		config, signer := newSSHServerTestIdentity(t)
		server := startSSHServerTestServer(t, config, newSSHServerTestHandler())
		raw, err := net.DialTimeout("tcp", server.listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		client := sshClientConfig(config.Username, signer)
		client.KeyExchanges = []string{kex}
		conn, _, _, err := gossh.NewClientConn(raw, "", client)
		if err != nil {
			t.Errorf("%s: %v", kex, err)
		} else {
			_ = conn.Close()
		}
		_ = raw.Close()
	}
}
