package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
	"github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

func TestURLFilterSubsetAndErrorStatistics(t *testing.T) {
	filter, err := CompileFilters([]contract.FilterList{{ID: "ads", Enabled: true, Text: "[Adblock Plus 2.0]\n! comment\n||example.com/ads/*\n@@||example.com/ads/allowed|\n||tracker.example^\nexample##.banner\n||bad.example$script\n/unsupported-regex/"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(filter.reports) != 1 || filter.reports[0].Accepted != 3 || filter.reports[0].Rejected != 3 || len(filter.reports[0].Errors) != 3 {
		t.Fatalf("report=%+v", filter.reports)
	}
	for _, test := range []struct {
		url     string
		blocked bool
	}{{"https://example.com/ads/banner.js", true}, {"http://sub.example.com/ads/banner.js", true}, {"https://example.com/ads/allowed", false}, {"https://badexample.com/ads/banner.js", false}, {"https://tracker.example/anything", true}, {"https://example.com/content", false}} {
		if got := filter.blocked(httptest.NewRequest("GET", test.url, nil)); got != test.blocked {
			t.Errorf("url=%s blocked=%v", test.url, got)
		}
	}
}

func TestUpstreamBalancingAndLimits(t *testing.T) {
	u, err := compileUpstream(contract.Upstream{ID: "u", Balance: "weighted_round_robin", MaxConcurrent: 1, Backends: []contract.Backend{{URL: "http://a.example", Weight: 1}, {URL: "http://b.example", Weight: 3}}})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for range 40 {
		b, err := u.pick()
		if err != nil {
			t.Fatal(err)
		}
		counts[b.url.Host]++
		u.finish(b, false)
	}
	if counts["a.example"] != 10 || counts["b.example"] != 30 {
		t.Fatalf("distribution=%v", counts)
	}
	release, err := u.acquire()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.acquire(); err == nil {
		t.Fatal("maximum concurrent requests exceeded")
	}
	release()
	b := u.backends[0]
	for range 3 {
		u.recordHealth(b, true)
	}
	if b.unavailableUntil.Load() == 0 {
		t.Fatal("passive failure did not quarantine backend")
	}
	for range 4 {
		chosen, err := u.pick()
		if err != nil {
			t.Fatal(err)
		}
		if chosen == b {
			t.Fatal("selected quarantined backend")
		}
		u.finish(chosen, false)
	}
	u.recordHealth(b, false)
	if b.unavailableUntil.Load() != 0 {
		t.Fatal("healthy backend did not recover")
	}
}

func TestRefreshFilterKeepsConcurrentChanges(t *testing.T) {
	var during func()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		during()
		_, _ = io.WriteString(w, "||ads.example^\n")
	}))
	t.Cleanup(server.Close)
	m, _ := newTestManager(t, contract.Config{Gateways: []contract.Gateway{{
		ID: "g", Name: "before", Enabled: true, Fallback: contract.Action{Type: "forward"},
		Filters: []contract.FilterList{{ID: "first", Name: "first"}, {ID: "ads", Name: "ads", URL: server.URL}},
	}}}, func(_ context.Context, destination netapi.Address, _ route.Target) (Selection, error) {
		return Selection{Identity: "direct", Proxy: direct.Default, Destination: destination}, nil
	})
	edit := func(change func(*contract.Gateway)) func() {
		return func() {
			config := m.Config()
			change(&config.Gateways[0])
			if _, err := m.Save(t.Context(), config); err != nil {
				t.Error(err)
			}
		}
	}

	// The list moves to another index while it is being downloaded.
	during = edit(func(g *contract.Gateway) { g.Name, g.Filters = "after", g.Filters[1:] })
	saved, err := m.RefreshFilter(t.Context(), "ads")
	if err != nil {
		t.Fatal(err)
	}
	g := saved.Gateways[0]
	if g.Name != "after" || len(g.Filters) != 1 || g.Filters[0].Text != "||ads.example^\n" || g.Filters[0].UpdatedAt.IsZero() {
		t.Fatalf("a concurrent change was lost: %+v", g)
	}

	during = edit(func(g *contract.Gateway) { g.Filters[0].URL += "/other" })
	if _, err := m.RefreshFilter(t.Context(), "ads"); !errors.Is(err, store.ErrConflict) {
		t.Fatal("the text of the previous source was stored for a new one", err)
	}
	during = edit(func(g *contract.Gateway) { g.Filters = nil })
	if _, err := m.RefreshFilter(t.Context(), "ads"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a deleted list was refreshed", err)
	}
	if got := m.Config().Gateways[0].Filters; len(got) != 0 {
		t.Fatalf("a deleted list returned: %+v", got)
	}
}
