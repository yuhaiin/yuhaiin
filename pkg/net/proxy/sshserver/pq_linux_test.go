package sshserver

import (
	"net"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestSSHServerPQMode(t *testing.T) {
	for _, tt := range []struct {
		mode string
		kex  string
		ok   bool
	}{
		{"", gossh.KeyExchangeCurve25519, true},
		{"", gossh.KeyExchangeMLKEM768X25519, true},
		{"require", gossh.KeyExchangeMLKEM768X25519, true},
		{"require", gossh.KeyExchangeCurve25519, false},
	} {
		config, signer := newSSHServerTestIdentity(t)
		config.PQMode = tt.mode
		server := startSSHServerTestServer(t, config, newSSHServerTestHandler())
		raw, err := net.DialTimeout("tcp", server.listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		client := sshClientConfig(config.Username, signer)
		client.KeyExchanges = []string{tt.kex}
		conn, _, _, err := gossh.NewClientConn(raw, "", client)
		if (err == nil) != tt.ok {
			t.Errorf("mode %q with %s: err = %v", tt.mode, tt.kex, err)
		}
		if err == nil {
			_ = conn.Close()
		}
		_ = raw.Close()
	}
}
