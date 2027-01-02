package secret_test

import (
	"reflect"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

func TestStripClearsSecretsAndAccountNames(t *testing.T) {
	type link struct {
		Name string
		URL  string `secret:"url"`
		Text string
		Any  any
	}
	value := link{
		Name: "https://example.test/list",
		URL:  "user:proof@",
		Text: "https://user:proof@example.test/list?token=proof#proof",
		Any:  node.SSH{User: "operator", Password: "proof", HostKey: "public"},
	}
	if !secret.Strip(&value) {
		t.Fatal("removal was not reported")
	}
	want := link{Name: "https://example.test/list", Text: "https://example.test/list", Any: node.SSH{HostKey: "public"}}
	if !reflect.DeepEqual(value, want) {
		t.Fatalf("%+v", value)
	}
	if secret.Strip(&value) {
		t.Fatal("a stripped value changed again")
	}

	// The editor keeps account names, only exports drop them.
	listener := inbound.Inbound{Protocol: inbound.NewTypedProtocol(inbound.HTTPProtocol{Username: "operator"})}
	masked, err := secret.Redact(listener)
	if err != nil || masked.Protocol.HTTP.Username != "operator" {
		t.Fatal("account name was hidden from the editor", err)
	}
	if !secret.Strip(&listener) || listener.Protocol.HTTP.Username != "" {
		t.Fatal("account name remained in an export")
	}
}
