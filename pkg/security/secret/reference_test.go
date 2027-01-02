package secret

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type repeatedLayer struct {
	Type     string
	Password string `secret:"true"`
}
type layeredConfig struct {
	ID     string
	Layers []repeatedLayer
}

func TestOpaqueReferencesPreserveRepeatedProtocolLayersOnReorder(t *testing.T) {
	old := layeredConfig{ID: "node", Layers: []repeatedLayer{{Type: "same", Password: "first-private-proof"}, {Type: "same", Password: "second-private-proof"}}}
	next, err := Redact(old)
	if err != nil {
		t.Fatal(err)
	}
	next.Layers[0], next.Layers[1] = next.Layers[1], next.Layers[0]
	if _, err := Merge(WithCapabilities(t.Context(), Capabilities{}), next, old); !errors.Is(err, ErrManage) {
		t.Fatal("reordering protected fields did not require secret management", err)
	}
	merged, err := Merge(WithCapabilities(t.Context(), Capabilities{Manage: true}), next, old)
	if err != nil || merged.Layers[0].Password != "second-private-proof" || merged.Layers[1].Password != "first-private-proof" {
		t.Fatal("reordered layers acquired the wrong password", err)
	}
}

func TestPreservedReferencesRejectForgeryAndStalePrivateRevisions(t *testing.T) {
	old := layeredConfig{ID: "node", Layers: []repeatedLayer{{Type: "same", Password: "private-proof"}}}
	next, err := Redact(old)
	if err != nil {
		t.Fatal(err)
	}
	text := next.Layers[0].Password
	payload, _, ok := strings.CutLast(strings.TrimPrefix(text, Preserved+"."), ".")
	if !ok {
		t.Fatal("reference is not bound")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || strings.Contains(string(decoded), "private-proof") {
		t.Fatal("reference exposes private configuration", err)
	}
	for _, replacement := range []string{text + "A", strings.Replace(text, "node", "different", 1) + "A"} {
		forged := next
		forged.Layers = append([]repeatedLayer(nil), next.Layers...)
		forged.Layers[0].Password = replacement
		if _, err := Merge(WithCapabilities(t.Context(), Capabilities{Manage: true}), forged, old); !errors.Is(err, ErrPreserved) {
			t.Fatal("forged preservation capability accepted", err)
		}
	}
	changed := layeredConfig{ID: "node", Layers: []repeatedLayer{{Type: "same", Password: "new-private-proof"}}}
	if _, err := Merge(WithCapabilities(t.Context(), Capabilities{Manage: true}), next, changed); !errors.Is(err, ErrPreserved) {
		t.Fatal("stale draft overwrote a newer credential", err)
	}
}

func TestReferencesSurviveARestartWithThePersistedKey(t *testing.T) {
	previous := referenceKey.Load()
	t.Cleanup(func() { referenceKey.Store(previous) })
	old := layeredConfig{ID: "node", Layers: []repeatedLayer{{Type: "same", Password: "private-proof"}}}
	ctx := WithCapabilities(t.Context(), Capabilities{})
	setKey := func(key string) {
		t.Helper()
		if err := SetReferenceKey([]byte(key)); err != nil {
			t.Fatal(err)
		}
	}
	setKey("the persisted installation key")
	masked, err := Redact(old)
	if err != nil {
		t.Fatal(err)
	}
	setKey("the key of another installation")
	if _, err := Merge(ctx, masked, old); !errors.Is(err, ErrPreserved) {
		t.Fatal("a reference signed with another key was accepted", err)
	}
	setKey("the persisted installation key")
	if merged, err := Merge(ctx, masked, old); err != nil || merged.Layers[0].Password != "private-proof" {
		t.Fatal("a reference did not survive a restart", err)
	}
	for _, short := range [][]byte{nil, {}, make([]byte, 15)} {
		if err := SetReferenceKey(short); err == nil {
			t.Fatalf("a key of %d bytes was accepted", len(short))
		}
	}
}

// Anyone can request HMACs of chosen messages under the persisted secret,
// because unknown logins get such a salt.
func TestReferenceKeyIsNotAnHMACUnderThePersistedSecret(t *testing.T) {
	previous := referenceKey.Load()
	t.Cleanup(func() { referenceKey.Store(previous) })
	persisted := []byte("sixteen byte key")
	if err := SetReferenceKey(persisted); err != nil {
		t.Fatal(err)
	}
	key := referenceKey.Load()[:]
	for _, label := range []string{"", "yuhaiin secret reference key v1", "yuhaiin secret references v1", "yuhaiin secret references v1\x01"} {
		mac := hmac.New(sha256.New, persisted)
		_, _ = mac.Write([]byte(label))
		if sum := mac.Sum(nil); bytes.Equal(sum[:16], key[:16]) || bytes.Equal(sum[:16], key[16:]) {
			t.Fatalf("the login %q reveals the reference key", label)
		}
	}
}

func TestListOfOneSecretURLSurvivesAnUnmodifiedSave(t *testing.T) {
	type document struct {
		ID   string
		URLs []string `secret:"urls" privilege:"secrets:manage"`
	}
	for _, urls := range [][]string{
		{"https://example.test/?key=a"},
		{"https://example.test/?key=a", "https://example.test/?key=b"},
	} {
		old := document{ID: "list", URLs: urls}
		masked, err := Redact(old)
		if err != nil || strings.Contains(masked.URLs[0], "key=a") {
			t.Fatal(masked, err)
		}
		merged, err := Merge(WithCapabilities(t.Context(), Capabilities{}), masked, old)
		if err != nil || !slices.Equal(merged.URLs, urls) {
			t.Fatalf("%d URLs: %v %v", len(urls), merged.URLs, err)
		}
	}
}

func TestHoldsMatchesRedaction(t *testing.T) {
	type document struct {
		URL    string            `secret:"url"`
		URLs   []string          `secret:"urls"`
		Values map[string]string `secret:"values"`
		Bytes  *[]byte           `secret:"true"`
		Nested any
		Plain  string
	}
	for name, tc := range map[string]struct {
		value document
		want  bool
	}{
		"empty":         {document{URLs: []string{}, Values: map[string]string{"a": ""}, Bytes: new([]byte), Plain: "x"}, false},
		"public":        {document{URL: "https://example.test/a", URLs: []string{"https://example.test/b"}}, false},
		"url":           {document{URL: "https://example.test/?key=a"}, true},
		"second url":    {document{URLs: []string{"https://example.test", "https://u:p@example.test"}}, true},
		"values":        {document{Values: map[string]string{"a": "", "b": "c"}}, true},
		"bytes":         {document{Bytes: new([]byte("x"))}, true},
		"interface":     {document{Nested: layeredConfig{Layers: []repeatedLayer{{}, {Password: "x"}}}}, true},
		"interface nil": {document{Nested: layeredConfig{}}, false},
	} {
		if got := Holds(tc.value); got != tc.want {
			t.Errorf("%s: Holds = %v, want %v", name, got, tc.want)
		}
		redacted, err := Redact(tc.value)
		if err != nil {
			t.Fatal(name, err)
		}
		if changed := !reflect.DeepEqual(redacted, tc.value); changed != tc.want {
			t.Errorf("%s: redaction changed the value = %v, want %v", name, changed, tc.want)
		}
	}
}
