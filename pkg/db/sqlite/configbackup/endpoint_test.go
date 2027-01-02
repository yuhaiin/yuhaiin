package configbackup

import (
	"strings"
	"testing"
)

func TestHTTPMockPayloadRedactionIsScoped(t *testing.T) {
	for _, document := range []string{
		`{"enabled":true,"other":{"data":"ordinary-data","dataBase64":"b3JkaW5hcnk="}}`,
		`{"enabled":true,"http_mock":{"data":"","dataBase64":null}}`,
	} {
		got, changed, err := Endpoint(document)
		if err != nil || changed || got != document {
			t.Fatalf("unrelated or empty payload changed: %q, %t, %v", got, changed, err)
		}
	}
}

func TestRealityIdentifierRedactionIsScoped(t *testing.T) {
	for _, document := range []string{
		`{"enabled":true,"other":{"short_id":"ordinary-id","shortIds":["ordinary-id"]}}`,
		`{"enabled":true,"reality":{"short_id":"","shortIds":[]}}`,
	} {
		got, changed, err := Endpoint(document)
		if err != nil || changed || got != document {
			t.Fatal("unrelated or empty identifiers changed", err)
		}
	}
	for _, document := range []string{
		`{"enabled":true,"transports":[{"type":"reality","reality":{"Short-IDs":["private-marker"]}}]}`,
		`{"enabled":true,"transports":[{"type":"reality","reality":{"shortIds":["private-marker"]}}]}`,
	} {
		if result, changed, err := Inbound(document); err != nil || !changed || strings.Contains(result, "private-marker") {
			t.Fatal("REALITY authentication array was not sanitized with its legacy aliases", err)
		}
	}
}

// Retired settings must not disable an endpoint that carries them.
func TestRetiredMembersKeepEndpointEnabled(t *testing.T) {
	for _, tt := range []struct {
		name     string
		validate func(string) (string, bool, error)
		document string
		changed  bool
	}{
		{"node", Node, `{"id":"n","enabled":true,"chain":[{"type":"tls","tls":{"enable":true,"pq_mode":"require"}}]}`, false},
		{"inbound", Inbound, `{"id":"i","enabled":true,"transports":[{"type":"tls_auto","tls_auto":{"serverNames":["a.example"],"pqMode":"prefer"}}]}`, false},
		{"tls members of earlier versions", Node, `{"id":"n","enabled":true,"chain":[{"type":"tls","tls":{"enable":true,"ca_cert":["AAE="]}},{"type":"tls","tls":{"enable":false}}]}`, false},
		{"tls_auto", Inbound, `{"id":"i","enabled":true,"transports":[{"type":"tls_auto","tls_auto":{"serverNames":["a.example"],"caAlgorithm":"ecdsa","cas":[{"id":"c","algorithm":"ecdsa","caCertBase64":"AAE=","caKeyBase64":""}],"ech":{"enabled":true,"pq":true}}}]}`, false},
		{"additional CA key", Inbound, `{"id":"i","enabled":true,"transports":[{"type":"tls_auto","tls_auto":{"serverNames":["a.example"],"cas":[{"caKeyBase64":"private-marker"}]}}]}`, true},
		{"unknown additional CA member", Inbound, `{"id":"i","enabled":true,"transports":[{"type":"tls_auto","tls_auto":{"serverNames":["a.example"],"cas":[{"other":"private-marker"}]}}]}`, true},
		{"unknown value", Node, `{"id":"n","enabled":true,"chain":[{"type":"tls","tls":{"enable":true,"pq_mode":"private-marker"}}]}`, true},
	} {
		got, changed, err := tt.validate(tt.document)
		if err != nil || changed != tt.changed || strings.Contains(got, `"enabled":true`) == tt.changed || strings.Contains(got, "private-marker") {
			t.Errorf("%s: %s, %t, %v", tt.name, got, changed, err)
		}
	}
}
