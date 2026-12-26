package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"testing"

	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func TestIsRetryableHTTP3ConnectFailure(t *testing.T) {
	cases := []struct {
		err   error
		retry bool
	}{
		{nil, false},
		{errors.New("connect-ip: failed to read response: http3: parsing frame failed: PROTOCOL_VIOLATION (remote)"), true},
		{errors.New("tls: access denied"), false},
		{errors.New("PROTOCOL_VIOLATION from unrelated phase"), false},
		{context.Canceled, false},
	}
	for _, tc := range cases {
		if got := isRetryableHTTP3ConnectFailure(tc.err); got != tc.retry {
			t.Errorf("isRetryableHTTP3ConnectFailure(%v) = %v, want %v", tc.err, got, tc.retry)
		}
	}
}

func TestPacketConnAfterShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	m := &Masque{ctx: ctx}
	pc, err := m.PacketConn(context.Background(), nil)
	if pc != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("PacketConn after shutdown = (%v, %v), want nil, net.ErrClosed", pc, err)
	}
}

func TestInvalidMASQUETransport(t *testing.T) {
	_, err := NewMasqueWithTransport(nil, nil, nil, nil, 1280, "h1")
	if err == nil {
		t.Fatal("unsupported MASQUE transport accepted")
	}
}

func TestMasquePQMode(t *testing.T) {
	for mode, ok := range map[string]bool{"": true, "prefer": true, "require": true, "off": false} {
		proxy, err := NewClient(contractnode.Masque{
			Endpoint: "127.0.0.1:443", URL: "https://localhost/masque", LocalAddresses: []string{"10.88.0.2/32"}, PQMode: mode,
		}, netapi.NewErrProxy(errors.New("unused bootstrap")))
		if (err == nil) != ok {
			t.Errorf("pq_mode %q: err = %v", mode, err)
		}
		if err != nil {
			continue
		}
		client := proxy.(*Masque)
		strict := client.TlsConfig.MinVersion == tls.VersionTLS13 && slices.Contains(client.TlsConfig.CurvePreferences, tls.X25519MLKEM768) &&
			!slices.Contains(client.TlsConfig.CurvePreferences, tls.X25519)
		if strict != (mode == "require") {
			t.Errorf("pq_mode %q: strict = %v", mode, strict)
		}
		_ = client.Close()
	}
}
