package resolver

import "testing"

func TestResolverPQMode(t *testing.T) {
	for _, kind := range []string{"doh", "dot", "doq", "doh3"} {
		for mode, ok := range map[string]bool{"": true, "prefer": true, "require": true, "requre": false} {
			r, err := New(Config{Type: kind, Host: "127.0.0.1", PQMode: mode})
			if (err == nil) != ok {
				t.Errorf("%s pqMode %q: err = %v", kind, mode, err)
			}
			if r != nil {
				_ = r.Close()
			}
		}
	}
}
