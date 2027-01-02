package resolver

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"

	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	dnsresolver "github.com/Asutorufa/yuhaiin/pkg/net/dns/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/net/dns/response"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
	"github.com/Asutorufa/yuhaiin/pkg/route"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

func TestCachedDNSFollowsRouteHostsAndFakeIP(t *testing.T) {
	p := newCachedPipeline(t)
	settings, routingSettings, routing, router, fake, root, calls := p.settings, p.routingSettings, p.routing, p.router, p.fake, p.root, &p.calls
	query := func(name string) netapi.DNSQuestion {
		return netapi.DNSQuestion{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}
	}
	check := func(name, want string, forceFake bool) {
		t.Helper()
		ctx := netapi.WithContext(t.Context())
		ctx.ConnOptions().Resolver().SetUseFakeIP(forceFake)
		before := calls.Load()
		msg, err := netapi.CachedDNS(ctx, root, query(name))
		if err != nil || len(msg.Answer) != 1 {
			t.Fatalf("cached %s: %v %v", name, msg, err)
		}
		got := msg.Answer[0].(*dns.A).Addr
		if want == "fake" {
			if !fake.FakeIPRanges()[0].Contains(got) {
				t.Fatalf("lost forced FakeIP: %s", got)
			}
		} else if got.String() != want {
			t.Fatalf("cached %s=%s want %s", name, got, want)
		}
		if calls.Load() != before {
			t.Fatal("cache-only lookup queried upstream")
		}
	}
	q := query("plain.example.")
	if _, err := router.RawCached(netapi.WithContext(t.Context()), q); !errors.Is(err, netapi.ErrDNSCacheMiss) {
		t.Fatalf("direct cache probe=%v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("direct routed cache probe performed I/O")
	}
	if _, err := netapi.CachedDNS(netapi.WithContext(t.Context()), root, q); !errors.Is(err, netapi.ErrDNSCacheMiss) {
		t.Fatalf("cold lookup=%v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("cold cache probe performed network I/O")
	}
	if _, err := root.Raw(netapi.WithContext(t.Context()), q); err != nil {
		t.Fatal(err)
	}
	check(q.Name, "192.0.2.1", false)
	routingSettings.DefaultMode = "proxy"
	if err := settings.SaveSettings(t.Context(), routingSettings); err != nil {
		t.Fatal(err)
	}
	if err := routing.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The cache fast path must follow the new mode instead of borrowing the
	// direct answer. No rule uses addresses, so the proxy resolver is still cold.
	if msg, err := netapi.CachedDNS(netapi.WithContext(t.Context()), root, q); !errors.Is(err, netapi.ErrDNSCacheMiss) {
		t.Fatalf("lookup after mode change=%v, %v", msg, err)
	}
	if _, err := root.Raw(netapi.WithContext(t.Context()), q); err != nil {
		t.Fatal(err)
	}
	check(q.Name, "192.0.2.2", false)
	check("hosts.example.", "203.0.113.7", false)
	check("local.example.", "203.0.113.8", true)
	// Allocating an address writes to the database, which the probe leaves to the
	// queued query.
	forced := func() context.Context {
		ctx := netapi.WithContext(t.Context())
		ctx.ConnOptions().Resolver().SetUseFakeIP(true)
		return ctx
	}
	if _, err := netapi.CachedDNS(forced(), root, query("synthetic.example.")); !errors.Is(err, netapi.ErrDNSCacheMiss) {
		t.Fatalf("unallocated FakeIP: %v", err)
	}
	if _, err := root.Raw(forced(), query("synthetic.example.")); err != nil {
		t.Fatal(err)
	}
	check("synthetic.example.", "fake", true)
	check("plain.example.", "192.0.2.2", true)
}

type cachedPipeline struct {
	db              *sqldb.DB
	settings        *store.RouteSettingsStore
	routingSettings contractroute.Config
	routing         *route.Rules
	router          *route.Route
	fake            *Fakedns
	root            *response.Resolver
	calls           atomic.Int32
}

func newCachedPipeline(t *testing.T) *cachedPipeline {
	t.Helper()
	p := &cachedPipeline{}
	calls := &p.calls
	oldDir := configuration.DataDir.Load()
	dataDir := t.TempDir()
	configuration.DataDir.Store(dataDir)
	t.Cleanup(func() { configuration.DataDir.Store(oldDir) })
	db, err := sqlite.Open(t.Context(), filepath.Join(dataDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	settings := store.NewRouteSettingsStore(db.DB())
	routingSettings := contractroute.Config{DefaultMode: "direct", DirectResolver: "left", ProxyResolver: "right"}
	if err := settings.SaveSettings(t.Context(), routingSettings); err != nil {
		t.Fatal(err)
	}
	resolvers := NewResolver(direct.Default)
	t.Cleanup(func() { _ = resolvers.Close() })
	for _, entry := range []struct{ name, ip string }{{"left", "192.0.2.1"}, {"right", "192.0.2.2"}} {
		ip := netip.MustParseAddr(entry.ip)
		upstream := dnsresolver.NewClient(dnsresolver.Config{Name: entry.name}, dnsresolver.TransportFunc(func(_ context.Context, req *dnsresolver.Request) (*dns.Msg, error) {
			calls.Add(1)
			if req.Question.Qtype == dns.TypeAAAA {
				return &dns.Msg{ID: req.ID, Response: true, Answer: []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: req.Question.Name, Class: dns.ClassINET, TTL: 600}, Addr: netip.MustParseAddr("2001:db8::1")}}}, nil
			}
			return &dns.Msg{ID: req.ID, Response: true, Answer: []dns.RR{&dns.A{Hdr: dns.Header{Name: req.Question.Name, Class: dns.ClassINET, TTL: 600}, Addr: ip}}}, nil
		}))
		resolvers.store.Store(entry.name, &Entry{Resolver: upstream})
	}
	lists := route.NewLists(store.NewRouteListStore(db.DB()), settings, dataDir)
	t.Cleanup(func() { _ = lists.Close() })
	router := route.NewRoute(nil, resolvers, lists, nil)
	routing := route.NewRules(store.NewRouteRuleStore(db.DB()), settings, router)
	t.Cleanup(func() { _ = routing.Close() })
	if err := routing.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	hosts := NewHosts(nil, router)
	hosts.Apply(map[string]string{"hosts.example": "203.0.113.7"})
	fake, err := NewFakeDNS(nil, hosts, filepath.Join(dataDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fake.Close() })
	useTestLists(fake, map[string][]string{"skip": {"synthetic.example"}, "white": {"plain.example"}})
	if err := fake.Apply(contract.FakeDNS{SkipCheckListIDs: []string{"skip"}, WhitelistListIDs: []string{"white"}}); err != nil {
		t.Fatal(err)
	}
	root := response.New(fake)
	if err := root.Apply(contract.ResponseRules{Rules: []contract.ResponseRule{{Domain: "local.example", QueryType: "A", Rcode: "NOERROR", TTL: 60, Answers: []string{"203.0.113.8"}}}}); err != nil {
		t.Fatal(err)
	}
	p.db, p.settings, p.routingSettings, p.routing, p.router, p.fake, p.root = db.DB(), settings, routingSettings, routing, router, fake, root
	return p
}

func (p *cachedPipeline) setDefaultMode(t *testing.T, mode string) {
	t.Helper()
	p.routingSettings.DefaultMode = mode
	if err := p.settings.SaveSettings(t.Context(), p.routingSettings); err != nil {
		t.Fatal(err)
	}
	if err := p.routing.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A queued miss must reuse the route decision made by its own cache probe
// instead of matching GeoIP/lists/processes/rules a second time.
func TestRawReusesCacheProbeRouteDecision(t *testing.T) {
	p := newCachedPipeline(t)
	answer := func(msg *dns.Msg, err error) string {
		t.Helper()
		if err != nil || len(msg.Answer) != 1 {
			t.Fatalf("raw: %v %v", msg, err)
		}
		return msg.Answer[0].(*dns.A).Addr.String()
	}
	// Warm the addresses IP-based routing needs; a TXT answer stays uncached,
	// so the probe completes routing but misses the answer itself.
	if _, err := p.root.Raw(netapi.WithContext(t.Context()), netapi.DNSQuestion{Name: "plain.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); err != nil {
		t.Fatal(err)
	}
	q := netapi.DNSQuestion{Name: "plain.example.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET}

	request := netapi.WithContext(t.Context())
	if _, err := netapi.CachedDNS(request, p.root, q); !errors.Is(err, netapi.ErrDNSCacheMiss) {
		t.Fatalf("probe=%v", err)
	}
	if err := request.ConnOptions().RouteIPError(); err != nil {
		t.Fatalf("probe deferred routing despite cached addresses: %v", err)
	}
	// A rule change after the probe proves Raw did not match again.
	p.setDefaultMode(t, "proxy")
	if got := answer(p.root.Raw(request, q)); got != "192.0.2.1" {
		t.Fatalf("queued miss re-matched the route: %s", got)
	}
	// The decision is consumed once; a later query on the store matches afresh.
	if got := answer(p.root.Raw(request, q)); got != "192.0.2.2" {
		t.Fatalf("reused a consumed decision: %s", got)
	}
}

// A probe that lacks routing addresses defers without recording a decision.
func TestCacheProbeDefersBeforeRuleMatching(t *testing.T) {
	p := newCachedPipeline(t)
	editor := store.NewRouteEditorStore(p.db)
	if _, err := editor.Save(t.Context(), contractroute.RuleDraft{Rule: contractroute.RouteRule{ID: "sites", Name: "Sites", Mode: "direct", Rules: []contractroute.RuleExpr{{Type: "host", Host: &contractroute.ListRef{List: "sites"}}}}, Lists: []contractroute.RouteListDetail{{ID: "sites", Name: "Sites", Type: "host", Source: contractroute.ListSource{Type: "local", Local: &contractroute.LocalSource{Lists: []string{"app.example", "10.0.0.0/8"}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := p.routing.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := p.calls.Load()
	request := netapi.WithContext(t.Context())
	q := netapi.DNSQuestion{Name: "cold.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if _, err := netapi.CachedDNS(request, p.root, q); !errors.Is(err, netapi.ErrDNSCacheMiss) {
		t.Fatalf("probe=%v", err)
	}
	if got, _ := request.ConnOptions().TakeDNSRouteDecision("cold.example"); got != nil {
		t.Fatalf("deferred probe recorded a decision: %v", got)
	}
	if p.calls.Load() != calls {
		t.Fatal("cold probe performed upstream I/O")
	}
	// Control: once the addresses are known, the same probe does decide.
	if _, err := p.root.Raw(netapi.WithContext(t.Context()), q); err != nil {
		t.Fatal(err)
	}
	request = netapi.WithContext(t.Context())
	_, _ = netapi.CachedDNS(request, p.root, netapi.DNSQuestion{Name: q.Name, Qtype: dns.TypeTXT, Qclass: q.Qclass})
	if got, _ := request.ConnOptions().TakeDNSRouteDecision("cold.example"); got == nil {
		t.Fatal("complete probe recorded no decision")
	}
}
