package route

import (
	"net"
	"testing"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/trie/maxminddb"
)

// A domain is resolved for its country only if a reached rule depends on it.
func TestGeoIPResolvesDomainsOnDemand(t *testing.T) {
	japan := &netapi.IPs{AAAA: []net.IP{net.ParseIP("2001:4860::1")}}
	geo := contract.RuleExpr{Type: "geoip", GeoIP: &contract.GeoIPExpr{Countries: "JP"}}
	udp := contract.RuleExpr{Type: "network", Network: &contract.NetworkExpr{Network: "udp"}}
	all := func(e ...contract.RuleExpr) contract.RuleExpr { return contract.RuleExpr{Type: "all", All: e} }
	not := func(e contract.RuleExpr) contract.RuleExpr { return contract.RuleExpr{Type: "not", Not: &e} }

	for _, tt := range []struct {
		name, host string
		rules      []contract.RouteRule
		ips        *netapi.IPs
		want, geo  string
		lookups    int
	}{
		{"no country rule", "app.example", []contract.RouteRule{listRule("name", hostExpr("sites"))}, japan, "name", "", 0},
		{"name match first", "app.example", []contract.RouteRule{listRule("name", hostExpr("sites")), listRule("geo", geo)}, japan, "name", "", 0},
		{"country first", "app.example", []contract.RouteRule{listRule("geo", geo), listRule("name", hostExpr("sites"))}, japan, "geo", "JP", 1},
		{"country can not change the result", "app.example", []contract.RouteRule{listRule("geo", all(geo, udp)), listRule("name", hostExpr("sites"))}, japan, "name", "", 0},
		{"negated country", "app.example", []contract.RouteRule{listRule("geo", not(geo)), listRule("name", hostExpr("sites"))}, japan, "name", "JP", 1},
		{"failed lookup", "app.example", []contract.RouteRule{listRule("geo", geo), listRule("name", hostExpr("sites"))}, nil, "name", "", 1},
		{"address", "[2001:4860::1]", []contract.RouteRule{listRule("geo", geo)}, nil, "geo", "JP", 0},
		{"address without a country rule", "[2001:4860::1]", nil, nil, "", "JP", 0},
	} {
		for _, record := range []bool{true, false} {
			t.Run(tt.name, func(t *testing.T) {
				matchers := newTestMatchers(t)
				matchers.list.lists = routeListBook{"sites": {"app.example"}}
				if err := matchers.Update(tt.rules...); err != nil {
					t.Fatal(err)
				}
				// Closing the lists closes the database.
				db, err := maxminddb.NewMaxMindDB("../net/trie/maxminddb/testdata/countries.mmdb")
				if err != nil {
					t.Fatal(err)
				}
				matchers.list.geoip = &struct{ m *maxminddb.MaxMindDB }{db}
				resolver := &countingResolver{ips: tt.ips}
				ctx := netapi.WithContext(t.Context())
				ctx.ConnOptions().Resolver().SetResolver(resolver)
				addr, err := netapi.ParseAddress("tcp", tt.host+":443")
				if err != nil {
					t.Fatal(err)
				}
				matchers.match(ctx, addr, record)
				if id, _ := ctx.MatchedRule(); id != tt.want || ctx.GetGeo() != tt.geo || resolver.calls != tt.lookups {
					t.Fatalf("rule=%q geo=%q lookups=%d, want %q %q %d", id, ctx.GetGeo(), resolver.calls, tt.want, tt.geo, tt.lookups)
				}
				if got := len(ctx.MatchHistory()) != 0; got != (record && len(tt.rules) != 0) {
					t.Fatalf("history = %+v, recording = %v", ctx.MatchHistory(), record)
				}
			})
		}
	}
}
