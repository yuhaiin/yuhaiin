package node

import (
	"encoding/base64"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestTLSReadsEarlierConfigurations(t *testing.T) {
	a, b := base64.StdEncoding.EncodeToString([]byte("first")), base64.StdEncoding.EncodeToString([]byte("second\n"))
	joined := []byte("first\nsecond\n")
	tls := func(v TLS) Protocol { return Protocol{Type: "tls", TLS: &v} }
	for name, tt := range map[string]struct {
		in   string
		want Protocol
	}{
		"bundle":           {`{"type":"tls","tls":{"ca_cert":"` + b + `"}}`, tls(TLS{CACert: []byte("second\n")})},
		"list":             {`{"type":"tls","tls":{"enable":true,"ca_cert":["` + a + `","","` + b + `"]}}`, tls(TLS{CACert: joined})},
		"empty list":       {`{"type":"tls","tls":{"enable":true,"ca_cert":[]}}`, tls(TLS{})},
		"null members":     {`{"type":"tls","tls":{"enable":null,"ca_cert":null}}`, tls(TLS{})},
		"presence enables": {`{"type":"tls","tls":{"servernames":["a.example"]}}`, tls(TLS{ServerNames: []string{"a.example"}})},
		"retired members":  {`{"type":"tls","tls":{"enable":true,"pq_mode":"require"}}`, tls(TLS{})},
		"disabled":         {`{"type":"tls","tls":{"enable":false,"servernames":["a.example"]}}`, Protocol{Type: "none", None: &None{}}},
		"quic is always on": {`{"type":"quic","quic":{"host":"h","tls":{"enable":false,"ca_cert":["` + b + `"]}}}`,
			Protocol{Type: "quic", Quic: &Quic{Host: "h", TLS: TLS{CACert: []byte("second\n")}}}},
		"hysteria2 is always on": {`{"type":"hysteria2","hysteria2":{"host":"h","auth":"x","tls":{"enable":false,"servernames":["a.example"]}}}`,
			Protocol{Type: "hysteria2", Hysteria2: &Hysteria2{Host: "h", Auth: "x", TLS: TLS{ServerNames: []string{"a.example"}}}}},
	} {
		t.Run(name, func(t *testing.T) {
			var got, got1 Protocol
			if err := json.Unmarshal([]byte(tt.in), &got); err != nil {
				t.Fatal(err)
			}
			if err := jsonv1.Unmarshal([]byte(tt.in), &got1); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) || !reflect.DeepEqual(got1, tt.want) {
				t.Fatalf("got %+v and %+v, want %+v", got, got1, tt.want)
			}
			if err := got.Validate(); err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(got)
			if err != nil || strings.Contains(string(data), "enable") || strings.Contains(string(data), `"ca_cert":[`) {
				t.Fatalf("saved %s, %v", data, err)
			}
			var again Protocol
			if err := json.Unmarshal(data, &again); err != nil || !reflect.DeepEqual(again, tt.want) {
				t.Fatalf("reloaded %+v, %v", again, err)
			}
		})
	}
}

// Strict decoders rely on both the error and its position.
func TestProtocolStrictDecoding(t *testing.T) {
	var node Node
	err := json.Unmarshal([]byte(`{"chain":[{"type":"none","none":{}},{"type":"tls","tls":{"enable":true,"other":1}}]}`), &node, json.RejectUnknownMembers(true))
	semantic, ok := errors.AsType[*json.SemanticError](err)
	if !ok || !errors.Is(semantic.Err, json.ErrUnknownName) || semantic.JSONPointer != "/chain/1/tls/other" {
		t.Fatalf("error = %#v", err)
	}
	if err := json.Unmarshal([]byte(`{"chain":[{"Type":"tls","TLS":{"Enable":true,"CA_Cert":[]}}]}`), &node, json.RejectUnknownMembers(true), json.MatchCaseInsensitiveNames(true)); err != nil || node.Chain[0].TLS == nil {
		t.Fatalf("case-insensitive: %+v, %v", node, err)
	}
}
