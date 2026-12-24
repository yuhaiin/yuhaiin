package gateway

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
	"github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func TestUpstreamPQMode(t *testing.T) {
	for _, tt := range []struct {
		mode      string
		classical bool
		status    int
	}{{"", false, 200}, {"", true, 200}, {"require", false, 200}, {"require", true, 502}} {
		up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
		up.TLS = &tls.Config{}
		if tt.classical {
			up.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
		}
		up.StartTLS()
		t.Cleanup(up.Close)
		p := &mockOutbound{destination: strings.TrimPrefix(up.URL, "https://")}
		trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
		e, err := NewEngine(contract.Gateway{Default: contract.Action{Type: "reverse_proxy", Upstream: "tls"}}, nil,
			[]contract.Upstream{{ID: "tls", TrustPEM: string(trust), PQMode: tt.mode, Backends: []contract.Backend{{URL: up.URL}}}},
			func(_ context.Context, dst netapi.Address, _ route.Target) (Selection, error) {
				return Selection{Identity: "tls", Proxy: p, Destination: dst}, nil
			})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = e.Close() })
		w := httptest.NewRecorder()
		e.ServeHTTP(w, httptest.NewRequest("GET", "http://app.example/", nil))
		if w.Code != tt.status {
			t.Errorf("mode %q classical %v: status %d, want %d", tt.mode, tt.classical, w.Code, tt.status)
		}
	}
}

func TestInterceptionPQMode(t *testing.T) {
	for _, mode := range []string{"", "require"} {
		config := echPathGatewayConfig([]string{"example.com"}, "reject")
		config.Interceptions[0].PQMode = mode
		m, _ := newTestManager(t, config, nil)
		for _, classical := range []bool{false, true} {
			address, workers := interceptListener(t, m, "example.com:443", "127.0.0.1:1")
			t.Cleanup(workers.Wait)
			raw, err := new(net.Dialer).DialContext(t.Context(), "tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &tls.Config{ServerName: "example.com", RootCAs: gatewayRootPool(t, m), NextProtos: []string{"http/1.1"}}
			if classical {
				cfg.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			client := tls.Client(raw, cfg)
			err = client.HandshakeContext(t.Context())
			_ = client.Close()
			if want := mode != "require" || !classical; (err == nil) != want {
				t.Errorf("mode %q classical %v: err = %v", mode, classical, err)
			}
		}
	}
}

func TestPQModeValidation(t *testing.T) {
	for name, mutate := range map[string]func(*contract.Config){
		"listener":           func(c *contract.Config) { c.Gateways[0].PQMode = "off" },
		"plaintext listener": func(c *contract.Config) { c.Gateways[0].PQMode = "require" },
		"interception":       func(c *contract.Config) { c.Interceptions[0].PQMode = "off" },
		"upstream": func(c *contract.Config) {
			c.Upstreams = []contract.Upstream{{ID: "u", PQMode: "off", Backends: []contract.Backend{{URL: "https://a.example"}}}}
		},
		"plaintext upstream": func(c *contract.Config) {
			c.Upstreams = []contract.Upstream{{ID: "u", PQMode: "require", Backends: []contract.Backend{{URL: "http://a.example"}}}}
		},
	} {
		config := echPathGatewayConfig([]string{"example.com"}, "reject")
		m, _ := newTestManager(t, config, nil)
		mutate(&config)
		if _, err := m.prepare(t.Context(), config); err == nil {
			t.Errorf("%s: invalid pqMode accepted", name)
		}
	}
}
