package node

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestIKEv2PostQuantum(t *testing.T) {
	for mode, ok := range map[string]bool{"": true, IKEv2PostQuantumPrefer: true, IKEv2PostQuantumRequire: true, IKEv2PostQuantumOff: true, "on": false} {
		if err := ValidateIKEv2PostQuantum(mode); (err == nil) != ok {
			t.Errorf("mode %q: err = %v", mode, err)
		}
		data, err := json.Marshal(IKEv2{PostQuantum: mode})
		if err != nil {
			t.Fatal(err)
		}
		var got IKEv2
		if err := json.Unmarshal(data, &got); err != nil || got.PostQuantum != mode {
			t.Errorf("mode %q round trip = %q, %v", mode, got.PostQuantum, err)
		}
	}
}

// Saved configurations must not grow fields until someone uses them.
func TestPostQuantumFieldsAreOmittedWhenUnset(t *testing.T) {
	for _, value := range []any{IKEv2{}, Reality{}, Masque{}, CloudflareWarpMasque{}, Wireguard{}, AmneziaWG{}} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"post_quantum", "require_pq", "pq_mode", "requirePreSharedKey"} {
			if strings.Contains(string(data), field) {
				t.Errorf("%T writes %s: %s", value, field, data)
			}
		}
	}
}
