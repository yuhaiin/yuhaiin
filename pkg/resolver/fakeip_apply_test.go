package resolver

import (
	"errors"
	"iter"
	"slices"
	"testing"

	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type staticHostLists map[string][]string

func (s staticHostLists) HostListValues(id string) (iter.Seq[string], error) {
	return slices.Values(s[id]), nil
}

func TestFakednsFailedApplyKeepsConfiguration(t *testing.T) {
	f, err := NewFakeDNS(
		netapi.NewErrProxy(errors.New("test dialer")),
		netapi.ErrorResolver(func(string) error { return nil }),
		t.TempDir()+"/state.db",
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	f.SetHostListSource(staticHostLists{"allow": {"App.example"}, "other": {"other.example"}})
	if err := f.Apply(contractresolver.FakeDNS{Enabled: true, WhitelistListIDs: []string{"allow"}}); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		for name, want := range map[string]string{
			"app.example.":   "whitelist",
			"APP.Example.":   "whitelist",
			"other.example.": "global_fakeip_enabled",
		} {
			if d, err := f.decide(netapi.WithContext(t.Context()), name); err != nil || d.reason != want {
				t.Fatalf("%s: %q, %v, want %q", name, d.reason, err, want)
			}
		}
	}
	check()

	f.dbPath = t.TempDir() // a directory can not be opened as a database
	err = f.Apply(contractresolver.FakeDNS{IPv4Range: "10.9.0.0/16", WhitelistListIDs: []string{"other"}})
	if err == nil {
		t.Fatal("Apply succeeded without a pool")
	}
	check()
	if !slices.Equal(f.config.WhitelistListIDs, []string{"allow"}) {
		t.Fatalf("failed configuration was kept: %+v", f.config)
	}
}
