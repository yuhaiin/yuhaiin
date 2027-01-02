package route

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type countingResolver struct {
	staticResolver
	ips   *netapi.IPs
	calls int
}

func (r *countingResolver) LookupIP(context.Context, string, ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	r.calls++
	if r.ips == nil {
		return nil, errors.New("lookup failed")
	}
	return r.ips, nil
}

type routeListBook map[string][]string

func (b routeListBook) detail(id string) contract.RouteListDetail {
	return contract.RouteListDetail{ID: id, Name: id, Type: "host", Source: contract.ListSource{Type: "local", Local: &contract.LocalSource{Lists: b[id]}}}
}

func (b routeListBook) ListRouteListDetails(context.Context) ([]contract.RouteListDetail, error) {
	var out []contract.RouteListDetail
	for id := range b {
		out = append(out, b.detail(id))
	}
	return out, nil
}

func (b routeListBook) GetRouteList(_ context.Context, id string) (contract.RouteListDetail, error) {
	return b.detail(id), nil
}

func (routeListBook) SaveRouteList(context.Context, contract.RouteListDetail, int64) error {
	return nil
}

func hostExpr(id string) contract.RuleExpr {
	return contract.RuleExpr{Type: "host", Host: &contract.ListRef{List: id}}
}

func listRule(id string, exprs ...contract.RuleExpr) contract.RouteRule {
	return contract.RouteRule{ID: id, Name: id, Mode: "direct", Rules: exprs}
}

func TestDomainMatchesListsByNameAndAddress(t *testing.T) {
	dualStack := &netapi.IPs{A: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("10.1.2.3")}, AAAA: []net.IP{net.ParseIP("2001:db8::1")}}
	both := func(a, b contract.RuleExpr) contract.RuleExpr {
		return contract.RuleExpr{Type: "all", All: []contract.RuleExpr{a, b}}
	}
	not := func(a contract.RuleExpr) contract.RuleExpr { return contract.RuleExpr{Type: "not", Not: &a} }
	udp := contract.RuleExpr{Type: "network", Network: &contract.NetworkExpr{Network: "udp"}}

	for _, tt := range []struct {
		name    string
		rules   []contract.RouteRule
		ips     *netapi.IPs
		want    string // matched rule
		lookups int
	}{
		{"address list before a name match", []contract.RouteRule{listRule("ip", hostExpr("lan")), listRule("name", hostExpr("sites"))}, dualStack, "ip", 1},
		{"name match before an address list", []contract.RouteRule{listRule("name", hostExpr("sites")), listRule("ip", hostExpr("lan"))}, dualStack, "name", 0},
		{"unmet name rule", []contract.RouteRule{listRule("name", both(hostExpr("sites"), udp)), listRule("ip", hostExpr("lan"))}, dualStack, "ip", 1},
		{"name and address", []contract.RouteRule{listRule("both", both(hostExpr("sites"), hostExpr("lan")))}, dualStack, "both", 1},
		{"every address counts", []contract.RouteRule{listRule("both", both(hostExpr("doc4"), hostExpr("doc6")))}, dualStack, "both", 1},
		{"negated address list", []contract.RouteRule{listRule("not", not(hostExpr("lan"))), listRule("name", hostExpr("sites"))}, dualStack, "name", 1},
		{"address can not change the result", []contract.RouteRule{listRule("ip", both(hostExpr("lan"), udp))}, dualStack, "", 0},
		{"no address lists", []contract.RouteRule{listRule("other", hostExpr("others"))}, dualStack, "", 0},
		{"failed lookup", []contract.RouteRule{listRule("ip", hostExpr("lan")), listRule("name", hostExpr("sites"))}, nil, "name", 1},
	} {
		for _, disk := range []bool{false, true} {
			t.Run(tt.name, func(t *testing.T) {
				oldDir := configuration.DataDir.Load()
				configuration.DataDir.Store(t.TempDir())
				t.Cleanup(func() { configuration.DataDir.Store(oldDir) })
				matchers := newTestMatchers(t)
				matchers.list.hostTrieDisk.Store(disk)
				matchers.list.lists = routeListBook{
					"sites": {"app.example"}, "others": {"other.example"},
					"lan": {"lan.example", "10.0.0.0/8"}, "doc4": {"192.0.2.0/24"}, "doc6": {"2001:db8::/32"},
				}
				if err := matchers.Update(tt.rules...); err != nil {
					t.Fatal(err)
				}
				resolver := &countingResolver{ips: tt.ips}
				ctx := netapi.WithContext(t.Context())
				ctx.ConnOptions().Resolver().SetResolver(resolver)
				addr, _ := netapi.ParseAddress("tcp", "app.example:443")
				matchers.Match(ctx, addr)
				if id, _ := ctx.MatchedRule(); id != tt.want || resolver.calls != tt.lookups {
					t.Fatalf("matched %q with %d lookups, want %q with %d", id, resolver.calls, tt.want, tt.lookups)
				}
				// The history describes one evaluation, not the abandoned one.
				seen := map[string]bool{}
				for _, entry := range ctx.MatchHistory() {
					if seen[entry.RuleID] {
						t.Fatalf("rule %q evaluated twice in %+v", entry.RuleID, ctx.MatchHistory())
					}
					seen[entry.RuleID] = true
				}
				if tt.want == "both" && len(ctx.ConnOptions().Lists()) < 2 {
					t.Fatalf("lists = %v", ctx.ConnOptions().Lists())
				}
				if lists := ctx.ConnOptions().Lists(); tt.want == "name" && !slices.Contains(lists, "sites") {
					t.Fatalf("lists = %v", lists)
				}
			})
		}
	}
}
