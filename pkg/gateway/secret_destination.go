package gateway

import (
	"context"
	"reflect"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
	"github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

// upstreamDestination is everything that decides who receives a forwarded request.
type upstreamDestination struct {
	Backends   []contract.Backend
	Outbound   route.Target
	ServerName string
	TrustPEM   string
}

func destinationOf(u contract.Upstream) upstreamDestination {
	return upstreamDestination{u.Backends, u.Outbound, u.ServerName, u.TrustPEM}
}

// authorizeUpstreamDestinations covers the reference an action's own fields cannot
// see: rewrite credentials are sent to whatever its named upstream resolves to.
// next must already have its markers resolved by secret.Merge.
func authorizeUpstreamDestinations(ctx context.Context, previous, next contract.Config) error {
	before := make(map[string]upstreamDestination)
	for _, g := range previous.Gateways {
		for _, u := range g.BackendPools {
			before[u.ID] = destinationOf(u)
		}
	}
	changed := make(map[string]bool)
	for _, g := range next.Gateways {
		for _, u := range g.BackendPools {
			if old, ok := before[u.ID]; ok && !reflect.DeepEqual(old, destinationOf(u)) {
				changed[u.ID] = true
			}
		}
	}
	for _, g := range next.Gateways {
		for action := range g.Actions() {
			if changed[action.Upstream] && secret.Holds(action.Rewrite) {
				return secret.AuthorizeChange(ctx, "gateway.upstream:"+action.Upstream)
			}
		}
	}
	return nil
}
