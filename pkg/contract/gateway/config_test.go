package gateway

import (
	json "encoding/json/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/contract/route"
)

func fixture() Config {
	return Config{Version: Version, Revision: 7, Gateways: []Gateway{{
		ID: "site", Name: "Site", Enabled: true,
		Listener: &Listener{Listen: "127.0.0.1:8080", TLSMode: "off"},
		Policies: []Rule{{
			ID: "path", Name: "Block ads", Enabled: true, Priority: 10,
			Match:  Condition{Field: "path", Operator: "prefix", Values: []string{"/ads/"}},
			Action: Action{Type: "block", Status: 204},
		}},
		BackendPools: []Upstream{{ID: "pool", Name: "Local", Backends: []Backend{{URL: "http://127.0.0.1:3000", Weight: 1}}, Balance: "round_robin"}},
		Interception: &Interception{Mode: "http_only", Domains: []string{"example.com"}, UnknownTLS: "passthrough"},
		Filters:      []FilterList{{ID: "filter", Name: "Ads", Enabled: true, Text: "||example.com/ads/*"}},
		Fallback:     Action{Type: "reverse_proxy", Upstream: "pool", Outbound: route.Target{Type: "inherit_route"}},
	}}}
}

func TestConfigValidatesOwnership(t *testing.T) {
	if err := fixture().Validate(); err != nil {
		t.Fatal(err)
	}
	other := func(c *Config) *Gateway {
		c.Gateways = append(c.Gateways, Gateway{ID: "other", Name: "Other", Fallback: Action{Type: "block"}})
		return &c.Gateways[1]
	}
	for _, tt := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"old version", func(c *Config) { c.Version = 1 }, "version"},
		{"shared rule", func(c *Config) { other(c).Policies = c.Gateways[0].Policies }, "HTTP policy"},
		{"shared pool", func(c *Config) { other(c).BackendPools = c.Gateways[0].BackendPools }, "backend pool"},
		{"shared filter", func(c *Config) { other(c).Filters = c.Gateways[0].Filters }, "URL filter"},
		{"foreign pool", func(c *Config) { other(c).Fallback = c.Gateways[0].Fallback }, "foreign backend pool"},
		{"missing pool", func(c *Config) { c.Gateways[0].BackendPools = nil }, "foreign backend pool"},
		{"duplicate gateway", func(c *Config) { other(c).ID = "site" }, "Gateway ID"},
		{"empty rule", func(c *Config) { c.Gateways[0].Policies[0].ID = "" }, "HTTP policy"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := fixture()
			tt.edit(&c)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

// Stored documents and older clients still carry per-resource revisions and the
// owner of a filter.
func TestConfigReadsEarlierDocuments(t *testing.T) {
	var got Config
	if err := json.Unmarshal([]byte(`{"version":2,"revision":4,"gateways":[{"id":"g","name":"G","revision":3,
		"listener":{"listen":"","tlsMode":"off"},
		"policies":[{"id":"r","revision":2,"match":{"any":[{"field":"host","value":"example.com"}]},"action":{"type":"block"}}],
		"backendPools":[{"id":"p","revision":1}],"filters":[{"id":"f","gatewayId":"g","revision":9}],"fallback":{"type":"block"}}]}`), &got); err != nil {
		t.Fatal(err)
	}
	normal := got.Normalize()
	if err := normal.Validate(); err != nil {
		t.Fatal(err)
	}
	g := normal.Gateways[0]
	if g.Listener != nil {
		t.Fatalf("an empty address became a listener: %+v", g.Listener)
	}
	if match := g.Policies[0].Match.Any[0]; !reflect.DeepEqual(match.Values, []string{"example.com"}) || match.Value != "" {
		t.Fatalf("legacy value was not migrated: %+v", match)
	}
	if got.Gateways[0].Listener == nil || got.Gateways[0].Policies[0].Match.Any[0].Value != "example.com" {
		t.Fatal("normalization changed its input")
	}
}
