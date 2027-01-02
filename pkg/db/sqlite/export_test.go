package sqlite

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/contract/node"
)

func stripNode(raw string) (string, bool, error) {
	return stripDocument(raw, func(n *node.Node) { n.Enabled = false })
}

func stripInbound(raw string) (string, bool, error) {
	return stripDocument(raw, func(i *inbound.Inbound) { i.Enabled = false })
}

func TestExportStripsRealityShortIDs(t *testing.T) {
	for _, name := range []string{"Short-IDs", "shortIds"} {
		result, changed, err := stripInbound(`{"enabled":true,"transports":[{"type":"reality","reality":{"` + name + `":["private-marker"]}}]}`)
		if err != nil || !changed || strings.Contains(result, "private-marker") {
			t.Fatal("REALITY authentication identifiers were exported", err)
		}
	}
	document := `{"enabled":true,"transports":[{"type":"reality","reality":{"shortIds":[]}}]}`
	if result, changed, err := stripInbound(document); err != nil || changed || result != document {
		t.Fatal("empty identifiers changed the document", err)
	}
}

// Retired settings must not disable an endpoint that carries them.
func TestRetiredMembersKeepEndpointEnabled(t *testing.T) {
	for _, tt := range []struct {
		name     string
		strip    func(string) (string, bool, error)
		document string
		changed  bool
	}{
		{"node", stripNode, `{"id":"n","enabled":true,"chain":[{"type":"tls","tls":{"enable":true,"pq_mode":"require"}}]}`, false},
		{"inbound", stripInbound, `{"id":"i","enabled":true,"transports":[{"type":"tls_auto","tls_auto":{"serverNames":["a.example"],"pqMode":"prefer"}}]}`, false},
		{"tls members of earlier versions", stripNode, `{"id":"n","enabled":true,"chain":[{"type":"tls","tls":{"enable":true,"ca_cert":["AAE="]}},{"type":"tls","tls":{"enable":false}}]}`, false},
		{"tls_auto", stripInbound, `{"id":"i","enabled":true,"transports":[{"type":"tls_auto","tls_auto":{"serverNames":["a.example"],"caAlgorithm":"ecdsa","cas":[{"id":"c","algorithm":"ecdsa","caCertBase64":"AAE=","caKeyBase64":""}],"ech":{"enabled":true,"pq":true}}}]}`, false},
		{"additional CA key", stripInbound, `{"id":"i","enabled":true,"transports":[{"type":"tls_auto","tls_auto":{"serverNames":["a.example"],"cas":[{"caKeyBase64":"private-marker"}]}}]}`, true},
		{"unknown additional CA member", stripInbound, `{"id":"i","enabled":true,"transports":[{"type":"tls_auto","tls_auto":{"serverNames":["a.example"],"cas":[{"other":"private-marker"}]}}]}`, true},
		{"unknown value", stripNode, `{"id":"n","enabled":true,"chain":[{"type":"tls","tls":{"enable":true,"pq_mode":"private-marker"}}]}`, true},
	} {
		got, changed, err := tt.strip(tt.document)
		if err != nil || changed != tt.changed || strings.Contains(got, `"enabled":true`) == tt.changed || strings.Contains(got, "private-marker") {
			t.Errorf("%s: %s, %t, %v", tt.name, got, changed, err)
		}
	}
}

// Exports rely on the contract tags alone. A field that is named like a
// credential must either be tagged or be listed here as public.
func TestEndpointCredentialFieldsAreTagged(t *testing.T) {
	credentials := []string{
		"user", "username", "password", "salamanderpassword", "sharedsecret", "localcookie", "peercookie", "psk", "secretkey", "presharedkey", "privatekey", "privatekeybase64", "privatekeypassphrase", "clientkeypem", "tlsauthkey", "tlscryptkey", "headerprotectionkey", "authkey", "authtoken", "bearertoken", "totpsecret", "token", "credentialref", "key", "keybase64", "cakeybase64", "mldsa65seed",
		"shortid", "shortids", "configyaml", "protoparam", "obfsparam", "data", "database64",
		"authentication.users", "hysteria2.auth", "vmess.id", "vless.uuid", "zerotier.identity",
	}
	seen := map[reflect.Type]bool{}
	checked := 0
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for field := range typ.Fields() {
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			name = normalizeMember(name)
			if slices.Contains(credentials, name) || slices.Contains(credentials, strings.ToLower(typ.Name())+"."+name) {
				checked++
				if field.Tag.Get("secret") == "" && field.Tag.Get("export") == "" {
					t.Errorf("%s.%s can hold a credential but is exported", typ, field.Name)
				}
			}
			check(field.Type)
		}
	}
	check(reflect.TypeFor[node.Node]())
	check(reflect.TypeFor[inbound.Inbound]())
	if checked < 50 {
		t.Fatal("only few credential fields were found", checked)
	}
}
