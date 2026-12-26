package resolver

import "testing"

func TestResolverValidatesPQMode(t *testing.T) {
	for mode, ok := range map[string]bool{"": true, "prefer": true, "Require": true, "on": false} {
		if err := (Resolver{ID: "a", Type: "dot", Host: "dns.example", PQMode: mode}).Validate(); (err == nil) != ok {
			t.Errorf("pqMode %q: err = %v", mode, err)
		}
	}
}
