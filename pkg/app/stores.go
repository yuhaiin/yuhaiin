package app

import (
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/store"
	backupstore "github.com/Asutorufa/yuhaiin/pkg/store/backup"
	"github.com/Asutorufa/yuhaiin/pkg/store/certificates"
)

// stores is the one set of configuration stores shared by the runtime and the
// management API. Every field is nil when no state database is available.
type stores struct {
	db              *sqldb.DB
	inbounds        *store.InboundStore
	settings        *store.SettingsStore
	backup          *backupstore.Store
	resolvers       *store.ResolverStore
	resolverConfig  *store.ResolverConfigStore
	routeSettings   *store.RouteSettingsStore
	routeRules      *store.RouteRuleStore
	routeLists      *store.RouteListStore
	routeRegistries *store.RouteRegistryStore
	routeEditor     *store.RouteEditorStore
	gateway         *store.GatewayStore
	certificates    *certificates.Store
	nodes           *store.NodeStore
	subscriptions   *store.SubscriptionStore
	systemNetwork   *store.SystemNetworkStore
	selectors       *store.SelectorStore
}

func newStores(db *sqldb.DB) stores {
	return stores{
		db:              db,
		inbounds:        store.NewInboundStore(db),
		settings:        store.NewSettingsStore(db),
		backup:          backupstore.New(db),
		resolvers:       store.NewResolverStore(db),
		resolverConfig:  store.NewResolverConfigStore(db),
		routeSettings:   store.NewRouteSettingsStore(db),
		routeRules:      store.NewRouteRuleStore(db),
		routeLists:      store.NewRouteListStore(db),
		routeRegistries: store.NewRouteRegistryStore(db),
		routeEditor:     store.NewRouteEditorStore(db),
		gateway:         store.NewGatewayStore(db),
		certificates:    certificates.New(db),
		nodes:           store.NewNodeStore(db),
		subscriptions:   store.NewSubscriptionStore(db),
		systemNetwork:   store.NewSystemNetworkStore(db),
		selectors:       store.NewSelectorStore(db),
	}
}
