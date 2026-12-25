package httpapi

import (
	"context"
	"fmt"
	"net/http"
)

// endpointID is a stable handler identifier. HTTP methods and URL patterns are
// intentionally kept in endpointRoutes, away from the handler implementation.
type endpointID string

type endpointRoute struct {
	endpoint endpointID
	pattern  string
}

func routePattern(route endpointRoute) string {
	if isStreamEndpoint(route.endpoint) {
		return route.pattern
	}
	return "POST /api/v2/rpc/" + string(route.endpoint)
}

func isStreamEndpoint(endpoint endpointID) bool {
	return endpoint == endpointToolsLogs || endpoint == endpointToolsLogsV2 || endpoint == endpointConnectionsEvents || endpoint == endpointRecoveryBackupDownload || endpoint == endpointRecoveryImportUpload
}

// Secret-bearing requests use small independent bounds without restricting
// unrelated configuration-import payloads accepted by the same RPC adapter.
var rpcBodyLimits = map[endpointID]int64{
	endpointSystemNetworkConfigPut:     4 << 20,
	endpointSystemNetworkPreview:       4 << 20,
	endpointSystemNetworkProtectionPut: 4 << 10,
	endpointCertificateSave:            128 << 10,
	endpointCertificateProviderSave:    8 << 10,
	endpointCertificateDelete:          1 << 10,
	endpointCertificateRenew:           1 << 10,
	endpointCertificateProviderDelete:  1 << 10,
	endpointUpdateApply:                4 << 10,
	endpointUpdateRollback:             4 << 10,
	endpointUpdateCancel:               4 << 10,
	endpointRecoveryImportPreview:      16 << 10,
	endpointRecoveryImportActivate:     16 << 10,
	endpointRecoveryBackupVerify:       16 << 10,
	endpointRecoveryBackupRetrieve:     4 << 10,
}

const (
	endpointLogsRecent                   endpointID = "logs.recent"
	endpointRuntimeStats                 endpointID = "runtime.stats"
	endpointProfilerSessions             endpointID = "profiler.sessions"
	endpointProfilerStart                endpointID = "profiler.start"
	endpointProfilerDelete               endpointID = "profiler.delete"
	endpointProfilerAnalyze              endpointID = "profiler.analyze"
	endpointCertificatesList             endpointID = "certificates.list"
	endpointCertificateSave              endpointID = "certificate.save"
	endpointCertificateDelete            endpointID = "certificate.delete"
	endpointCertificateRenew             endpointID = "certificate.renew"
	endpointCertificateProviderSave      endpointID = "certificate.provider.save"
	endpointCertificateProviderDelete    endpointID = "certificate.provider.delete"
	endpointGatewayFilterRefresh         endpointID = "gateway.filters.refresh"
	endpointGatewayWorkspaceGet          endpointID = "gateway.workspace.get"
	endpointGatewayWorkspacePut          endpointID = "gateway.workspace.put"
	endpointGatewayStatus                endpointID = "gateway.status"
	endpointGatewayStatisticsReset       endpointID = "gateway.statistics.reset"
	endpointGatewayStatistics            endpointID = "gateway.statistics"
	endpointGatewayTest                  endpointID = "gateway.test"
	endpointGatewayCAStatus              endpointID = "gateway.ca.status"
	endpointGatewayCAGenerate            endpointID = "gateway.ca.generate"
	endpointGatewayCAImport              endpointID = "gateway.ca.import"
	endpointInfo                         endpointID = "info"
	endpointFrontendStatus               endpointID = "frontend.status"
	endpointFrontendCheck                endpointID = "frontend.check"
	endpointFrontendApply                endpointID = "frontend.apply"
	endpointFrontendRollback             endpointID = "frontend.rollback"
	endpointFrontendReset                endpointID = "frontend.reset"
	endpointUpdateCheck                  endpointID = "update.check"
	endpointUpdateApply                  endpointID = "update.apply"
	endpointUpdateStatus                 endpointID = "update.status"
	endpointUpdateHistory                endpointID = "update.history"
	endpointUpdateRollback               endpointID = "update.rollback"
	endpointUpdateCancel                 endpointID = "update.cancel"
	endpointBackupRun                    endpointID = "backup.run"
	endpointBackupRestore                endpointID = "backup.restore"
	endpointRecoveryBackupStatus         endpointID = "backup.recovery.status"
	endpointRecoveryBackupCreate         endpointID = "backup.recovery.create"
	endpointRecoveryBackupDownload       endpointID = "backup.recovery.download"
	endpointRecoveryBackupDelete         endpointID = "backup.recovery.delete"
	endpointRecoveryBackupRetry          endpointID = "backup.recovery.retry"
	endpointRecoveryBackupVerify         endpointID = "backup.recovery.verify"
	endpointRecoveryBackupRetrieve       endpointID = "backup.recovery.retrieve"
	endpointRecoveryImportList           endpointID = "backup.recovery.imports"
	endpointRecoveryImportUpload         endpointID = "backup.recovery.import.upload"
	endpointRecoveryImportPreview        endpointID = "backup.recovery.import.preview"
	endpointRecoveryImportActivate       endpointID = "backup.recovery.import.activate"
	endpointRecoveryImportDiscard        endpointID = "backup.recovery.import.discard"
	endpointRecoveryRestoreStatus        endpointID = "backup.recovery.restore.status"
	endpointToolsDiagnostics             endpointID = "tools.diagnostics"
	endpointToolsInterfaces              endpointID = "tools.interfaces"
	endpointToolsLicenses                endpointID = "tools.licenses"
	endpointToolsLogs                    endpointID = "tools.logs"
	endpointToolsLogsV2                  endpointID = "tools.logs.v2"
	endpointConnectionsTotal             endpointID = "connections.total"
	endpointConnectionsTraffic           endpointID = "connections.traffic"
	endpointConnectionsTelemetry         endpointID = "connections.telemetry"
	endpointConnectionsStatistics        endpointID = "connections.statistics"
	endpointConnectionsStatisticsReset   endpointID = "connections.statistics.reset"
	endpointConnectionsEvents            endpointID = "connections.events"
	endpointConnections                  endpointID = "connections"
	endpointConnectionsTrace             endpointID = "connections.trace"
	endpointConnectionsClose             endpointID = "connections.close"
	endpointConnectionsFailedHistory     endpointID = "connections.failed_history"
	endpointConnectionsHistory           endpointID = "connections.history"
	endpointSubscriptionsUpdate          endpointID = "subscriptions.update"
	endpointShareFeeds                   endpointID = "share.feeds"
	endpointShareFeedPreview             endpointID = "share.feed.preview"
	endpointNodesGroups                  endpointID = "nodes.groups"
	endpointNodesSelected                endpointID = "nodes.selected"
	endpointNodesSelect                  endpointID = "nodes.select"
	endpointNodesImportPreview           endpointID = "nodes.import.preview"
	endpointInboundStatuses              endpointID = "inbounds.status"
	endpointLANLinkInvite                endpointID = "inbound.lan_link.invite"
	endpointLANLinkRevoke                endpointID = "inbound.lan_link.revoke"
	endpointLANLinkClients               endpointID = "inbound.lan_link.clients"
	endpointLANLinkAction                endpointID = "inbound.lan_link.action"
	endpointLANLinkNetworks              endpointID = "inbound.lan_link.networks"
	endpointInboundEvents                endpointID = "inbound.events"
	endpointInboundRetry                 endpointID = "inbound.retry"
	endpointInboundCapabilities          endpointID = "inbound.capabilities"
	endpointSystemNetworkConfigGet       endpointID = "systemNetwork.config.get"
	endpointSystemNetworkConfigPut       endpointID = "systemNetwork.config.put"
	endpointSystemNetworkStatus          endpointID = "systemNetwork.status"
	endpointSystemNetworkInterfaces      endpointID = "systemNetwork.interfaces"
	endpointSystemNetworkPreview         endpointID = "systemNetwork.preview"
	endpointSystemNetworkRoutes          endpointID = "systemNetwork.routes"
	endpointSystemNetworkOutbound        endpointID = "systemNetwork.outbound"
	endpointSystemNetworkProtection      endpointID = "systemNetwork.protection.get"
	endpointSystemNetworkProtectionPut   endpointID = "systemNetwork.protection.put"
	endpointSystemNetworkProtectionRules endpointID = "systemNetwork.protection.rules"
	endpointNodePeerTunnelPeers          endpointID = "nodes.peer_tunnel_peers"
	endpointNodesActive                  endpointID = "nodes.active"
	endpointNodeUse                      endpointID = "node.use"
	endpointNodeStatuses                 endpointID = "nodes.status"
	endpointNodeSpeed                    endpointID = "node.speed"
	endpointNodeLatency                  endpointID = "node.latency"
	endpointNodeClose                    endpointID = "node.close"
	endpointNodeExtraInfo                endpointID = "node.extra"
	endpointRouteActivation              endpointID = "route.activation"
	endpointRouteApply                   endpointID = "route.apply"
	endpointRouteListRefresh             endpointID = "route.lists.refresh"
	endpointRouteListActivation          endpointID = "route.lists.activation"
	endpointRouteRulesPriority           endpointID = "route.rules.priority"
	endpointRouteRulesTest               endpointID = "route.rules.test"
	endpointRouteRulesBlockHistory       endpointID = "route.rules.block_history"
	endpointNodesImportCommit            endpointID = "nodes.import.commit"

	endpointSettingsGet           endpointID = "settings.get"
	endpointSettingsPut           endpointID = "settings.put"
	endpointBackupConfigGet       endpointID = "backup.config.get"
	endpointBackupConfigPut       endpointID = "backup.config.put"
	endpointResolverResponsesGet  endpointID = "resolver.responses.get"
	endpointResolverResponsesPut  endpointID = "resolver.responses.put"
	endpointResolverHostsGet      endpointID = "resolver.hosts.get"
	endpointResolverHostsPut      endpointID = "resolver.hosts.put"
	endpointResolverFakeDNSGet    endpointID = "resolver.fakedns.get"
	endpointResolverFakeDNSPut    endpointID = "resolver.fakedns.put"
	endpointResolverServerGet     endpointID = "resolver.server.get"
	endpointResolverServerPut     endpointID = "resolver.server.put"
	endpointDNSHistoryList        endpointID = "dns.history.list"
	endpointDNSHistoryGet         endpointID = "dns.history.get"
	endpointDNSHistoryStats       endpointID = "dns.history.stats"
	endpointDNSHistoryClear       endpointID = "dns.history.clear"
	endpointDNSHistorySettingsGet endpointID = "dns.history.settings.get"
	endpointDNSHistorySettingsPut endpointID = "dns.history.settings.put"
	endpointFakeIPEntries         endpointID = "resolver.fakeip.entries"
	endpointFakeIPEntryDelete     endpointID = "resolver.fakeip.entry.delete"
	endpointResolverCacheGet      endpointID = "resolver.cache.get"
	endpointResolverCacheDelete   endpointID = "resolver.cache.delete"
	endpointSubscriptionsGet      endpointID = "subscriptions.get"
	endpointSubscriptionsPut      endpointID = "subscriptions.put"
	endpointSubscriptionsDelete   endpointID = "subscriptions.delete"
	endpointShareFeedCreate       endpointID = "share.feed.create"
	endpointShareFeedPut          endpointID = "share.feed.put"
	endpointShareFeedDelete       endpointID = "share.feed.delete"
	endpointShareFeedRotate       endpointID = "share.feed.rotate"
	endpointInboundConfigGet      endpointID = "inbounds.config.get"
	endpointTrafficControlGet     endpointID = "traffic_control.get"
	endpointTrafficControlStatus  endpointID = "traffic_control.status"
	endpointTrafficControlPut     endpointID = "traffic_control.put"
	endpointInboundConfigPut      endpointID = "inbounds.config.put"
	endpointInboundsGet           endpointID = "inbounds.get"
	endpointInboundsPost          endpointID = "inbounds.post"
	endpointInboundGet            endpointID = "inbound.get"
	endpointInboundPut            endpointID = "inbound.put"
	endpointInboundDelete         endpointID = "inbound.delete"
	endpointNodesGet              endpointID = "nodes.get"
	endpointNodesPost             endpointID = "nodes.post"
	endpointNodeGet               endpointID = "node.get"
	endpointNodePut               endpointID = "node.put"
	endpointNodeDelete            endpointID = "node.delete"
	endpointResolversGet          endpointID = "resolvers.get"
	endpointResolversPost         endpointID = "resolvers.post"
	endpointResolverGet           endpointID = "resolver.get"
	endpointHostEntries           endpointID = "resolver.hosts.entries"
	endpointHostEntryGet          endpointID = "resolver.hosts.entry.get"
	endpointHostEntryPost         endpointID = "resolver.hosts.entry.post"
	endpointHostEntryPut          endpointID = "resolver.hosts.entry.put"
	endpointHostEntryDelete       endpointID = "resolver.hosts.entry.delete"
	endpointResolverTest          endpointID = "resolver.test"
	endpointResolverQueryTypes    endpointID = "resolver.query_types"
	endpointResolverPut           endpointID = "resolver.put"
	endpointResolverDelete        endpointID = "resolver.delete"
	endpointRouteConfigGet        endpointID = "route.config.get"
	endpointRouteConfigPut        endpointID = "route.config.put"
	endpointRouteGeoIPCountries   endpointID = "route.geoip.countries"
	endpointRouteListsGet         endpointID = "route.lists.get"
	endpointRouteListsPost        endpointID = "route.lists.post"
	endpointRouteListConfigGet    endpointID = "route.lists.config.get"
	endpointRouteListConfigPut    endpointID = "route.lists.config.put"
	endpointRouteListGet          endpointID = "route.list.get"
	endpointRouteListPut          endpointID = "route.list.put"
	endpointRouteListDelete       endpointID = "route.list.delete"
	endpointRouteRegistriesGet    endpointID = "route.registries.get"
	endpointRouteRegistriesPost   endpointID = "route.registries.post"
	endpointRouteRegistryPut      endpointID = "route.registry.put"
	endpointRouteRegistryDelete   endpointID = "route.registry.delete"
	endpointRouteRegistryCatalogs endpointID = "route.registries.catalogs"
	endpointRouteRulesGet         endpointID = "route.rules.get"
	endpointRouteRulesPost        endpointID = "route.rules.post"
	endpointRouteRuleGet          endpointID = "route.rule.get"
	endpointRouteRulePut          endpointID = "route.rule.put"
	endpointRouteRuleDelete       endpointID = "route.rule.delete"
	endpointSelectorsGet          endpointID = "outbound.selectors.get"
	endpointSelectorPut           endpointID = "outbound.selector.put"
	endpointSelectorDelete        endpointID = "outbound.selector.delete"
	endpointMonitoringGet         endpointID = "node.monitoring.get"
	endpointMonitoringPut         endpointID = "node.monitoring.put"
	endpointMonitoringNetwork     endpointID = "node.monitoring.network.put"
	endpointSelectorStatus        endpointID = "outbound.selector.status"
	endpointSelectorReferences    endpointID = "outbound.selector.references"
)

var endpointRoutes = []endpointRoute{
	{endpointLogsRecent, "POST /api/v2/logs/recent"},
	{endpointRuntimeStats, "GET /api/v2/runtime/stats"},
	{endpointProfilerSessions, "GET /api/v2/profiler"},
	{endpointProfilerStart, "POST /api/v2/profiler"},
	{endpointProfilerDelete, "DELETE /api/v2/profiler/{id}"},
	{endpointProfilerAnalyze, "POST /api/v2/profiler/{id}/analyze"},
	{endpointCertificatesList, "GET /api/v2/certificates"},
	{endpointCertificateSave, "PUT /api/v2/certificates"},
	{endpointCertificateDelete, "DELETE /api/v2/certificates/{id}"},
	{endpointCertificateRenew, "POST /api/v2/certificates/{id}/renew"},
	{endpointCertificateProviderSave, "PUT /api/v2/certificates/providers"},
	{endpointCertificateProviderDelete, "DELETE /api/v2/certificates/providers/{id}"},
	{endpointGatewayFilterRefresh, "POST /api/v2/gateway/filters/refresh"},
	{endpointGatewayWorkspaceGet, "GET /api/v2/gateway/workspace"},
	{endpointGatewayWorkspacePut, "PUT /api/v2/gateway/workspace"},
	{endpointGatewayStatus, "GET /api/v2/gateway/status"},
	{endpointGatewayStatisticsReset, "POST /api/v2/gateway/statistics/reset"},
	{endpointGatewayStatistics, "GET /api/v2/gateway/statistics"},
	{endpointGatewayTest, "POST /api/v2/gateway/test"},
	{endpointGatewayCAStatus, "GET /api/v2/gateway/ca"},
	{endpointGatewayCAGenerate, "POST /api/v2/gateway/ca/generate"},
	{endpointGatewayCAImport, "POST /api/v2/gateway/ca/import"},
	{endpointInfo, "GET /api/v2/info"},
	{endpointFrontendStatus, "GET /api/v2/frontend/status"},
	{endpointFrontendCheck, "POST /api/v2/frontend/check"},
	{endpointFrontendApply, "POST /api/v2/frontend/apply"},
	{endpointFrontendRollback, "POST /api/v2/frontend/rollback"},
	{endpointFrontendReset, "POST /api/v2/frontend/reset"},
	{endpointUpdateCheck, "POST /api/v2/update/check"},
	{endpointUpdateApply, "POST /api/v2/update/apply"},
	{endpointUpdateStatus, "GET /api/v2/update/status"},
	{endpointUpdateHistory, "GET /api/v2/update/history"},
	{endpointUpdateRollback, "POST /api/v2/update/rollback"},
	{endpointUpdateCancel, "POST /api/v2/update/cancel"},
	{endpointSettingsGet, "GET /api/v2/settings"},
	{endpointSettingsPut, "PUT /api/v2/settings"},
	{endpointBackupConfigGet, "GET /api/v2/backup/config"},
	{endpointBackupConfigPut, "PUT /api/v2/backup/config"},
	{endpointBackupRun, "POST /api/v2/backup/run"},
	{endpointBackupRestore, "POST /api/v2/backup/restore"},
	{endpointRecoveryBackupStatus, "GET /api/v2/backup/recovery"},
	{endpointRecoveryBackupCreate, "POST /api/v2/backup/recovery"},
	{endpointRecoveryBackupDownload, "GET /api/v2/backup/recovery/{id}/download"},
	{endpointRecoveryBackupDelete, "DELETE /api/v2/backup/recovery/{id}"},
	{endpointRecoveryBackupRetry, "POST /api/v2/backup/recovery/{id}/retry"},
	{endpointRecoveryBackupVerify, "POST /api/v2/backup/recovery/{id}/verify"},
	{endpointRecoveryBackupRetrieve, "POST /api/v2/backup/recovery/{id}/retrieve"},
	{endpointRecoveryImportList, "GET /api/v2/backup/recovery/imports"},
	{endpointRecoveryImportUpload, "POST /api/v2/backup/recovery/imports"},
	{endpointRecoveryImportPreview, "POST /api/v2/backup/recovery/imports/{id}/preview"},
	{endpointRecoveryImportDiscard, "DELETE /api/v2/backup/recovery/imports/{id}"},
	{endpointRecoveryImportActivate, "POST /api/v2/backup/recovery/imports/{id}/activate"},
	{endpointRecoveryRestoreStatus, "GET /api/v2/backup/recovery/restore"},
	{endpointToolsDiagnostics, "POST /api/v2/tools/diagnostics"},
	{endpointToolsInterfaces, "GET /api/v2/tools/interfaces"},
	{endpointToolsLicenses, "GET /api/v2/tools/licenses"},
	{endpointToolsLogs, "GET /api/v2/tools/logs"},
	{endpointToolsLogsV2, "GET /api/v2/tools/logs/v2"},
	{endpointConnectionsTotal, "GET /api/v2/connections/total"},
	{endpointConnectionsTraffic, "GET /api/v2/connections/traffic"},
	{endpointConnectionsTelemetry, "GET /api/v2/connections/telemetry"},
	{endpointConnectionsStatistics, "GET /api/v2/connections/statistics"},
	{endpointConnectionsStatisticsReset, "POST /api/v2/connections/statistics/reset"},
	{endpointConnectionsEvents, "GET /api/v2/connections/events"},
	{endpointConnections, "GET /api/v2/connections"},
	{endpointConnectionsTrace, "POST /api/v2/connections/trace"},
	{endpointConnectionsClose, "POST /api/v2/connections/close"},
	{endpointConnectionsFailedHistory, "GET /api/v2/connections/failed-history"},
	{endpointConnectionsHistory, "GET /api/v2/connections/history"},
	{endpointResolverResponsesGet, "GET /api/v2/resolver/responses"},
	{endpointResolverResponsesPut, "PUT /api/v2/resolver/responses"},
	{endpointResolverHostsGet, "GET /api/v2/resolver/hosts"},
	{endpointResolverHostsPut, "PUT /api/v2/resolver/hosts"},
	{endpointResolverFakeDNSGet, "GET /api/v2/resolver/fakedns"},
	{endpointResolverFakeDNSPut, "PUT /api/v2/resolver/fakedns"},
	{endpointResolverServerGet, "GET /api/v2/resolver/server"},
	{endpointResolverServerPut, "PUT /api/v2/resolver/server"},
	{endpointDNSHistoryList, "GET /api/v2/dns/history"},
	{endpointDNSHistoryStats, "GET /api/v2/dns/history/stats"},
	{endpointDNSHistorySettingsGet, "GET /api/v2/dns/history/settings"},
	{endpointDNSHistorySettingsPut, "PUT /api/v2/dns/history/settings"},
	// After the fixed paths: {id} would otherwise match "stats" and "settings".
	{endpointDNSHistoryGet, "GET /api/v2/dns/history/{id}"},
	{endpointDNSHistoryClear, "DELETE /api/v2/dns/history"},
	{endpointFakeIPEntries, "GET /api/v2/resolver/fakeip/entries"},
	{endpointFakeIPEntryDelete, "DELETE /api/v2/resolver/fakeip/entries/{ip}/{domain}"},
	{endpointResolverCacheGet, "GET /api/v2/resolver/cache"},
	{endpointResolverCacheDelete, "DELETE /api/v2/resolver/cache/{resolver}/{domain}"},
	{endpointSubscriptionsGet, "GET /api/v2/subscriptions"},
	{endpointSubscriptionsPut, "PUT /api/v2/subscriptions"},
	{endpointSubscriptionsDelete, "DELETE /api/v2/subscriptions"},
	{endpointSubscriptionsUpdate, "POST /api/v2/subscriptions/update"},
	{endpointShareFeeds, "GET /api/v2/share-feeds"},
	{endpointShareFeedCreate, "POST /api/v2/share-feeds"},
	{endpointShareFeedPreview, "POST /api/v2/share-feeds/preview"},
	{endpointShareFeedPut, "PUT /api/v2/share-feeds/{id}"},
	{endpointShareFeedDelete, "DELETE /api/v2/share-feeds/{id}"},
	{endpointShareFeedRotate, "POST /api/v2/share-feeds/{id}/rotate"},
	{endpointInboundConfigGet, "GET /api/v2/inbounds/config"},
	{endpointTrafficControlGet, "GET /api/v2/traffic-control"},
	{endpointTrafficControlStatus, "GET /api/v2/traffic-control/status"},
	{endpointTrafficControlPut, "PUT /api/v2/traffic-control"},
	{endpointInboundConfigPut, "PUT /api/v2/inbounds/config"},
	{endpointInboundsGet, "GET /api/v2/inbounds"},
	{endpointInboundCapabilities, "GET /api/v2/inbounds/capabilities"},
	{endpointSystemNetworkConfigGet, "GET /api/v2/system-network/config"},
	{endpointSystemNetworkConfigPut, "PUT /api/v2/system-network/config"},
	{endpointSystemNetworkStatus, "GET /api/v2/system-network/status"},
	{endpointSystemNetworkInterfaces, "GET /api/v2/system-network/interfaces"},
	{endpointSystemNetworkPreview, "POST /api/v2/system-network/preview"},
	{endpointSystemNetworkRoutes, "GET /api/v2/system-network/routes"},
	{endpointSystemNetworkOutbound, "GET /api/v2/system-network/outbound"},
	{endpointSystemNetworkProtection, "GET /api/v2/system-network/protection"},
	{endpointSystemNetworkProtectionPut, "PUT /api/v2/system-network/protection"},
	{endpointSystemNetworkProtectionRules, "GET /api/v2/system-network/protection/rules"},
	{endpointInboundsPost, "POST /api/v2/inbounds"},
	{endpointInboundStatuses, "GET /api/v2/inbounds/status"},
	{endpointLANLinkInvite, "POST /api/v2/inbounds/{id}/lan-link/invite"},
	{endpointLANLinkRevoke, "POST /api/v2/inbounds/{id}/lan-link/revoke"},
	{endpointLANLinkClients, "GET /api/v2/inbounds/{id}/lan-link/clients"},
	{endpointLANLinkAction, "POST /api/v2/inbounds/{id}/lan-link/action"},
	{endpointLANLinkNetworks, "GET /api/v2/inbounds/lan-link/networks"},
	{endpointInboundEvents, "GET /api/v2/inbounds/{id}/events"},
	{endpointInboundRetry, "POST /api/v2/inbounds/{id}/retry"},
	{endpointInboundGet, "GET /api/v2/inbounds/{id}"},
	{endpointInboundPut, "PUT /api/v2/inbounds/{id}"},
	{endpointInboundDelete, "DELETE /api/v2/inbounds/{id}"},
	{endpointNodesGet, "GET /api/v2/nodes"},
	{endpointNodesGroups, "GET /api/v2/nodes/groups"},
	{endpointNodesPost, "POST /api/v2/nodes"},
	{endpointNodesImportPreview, "POST /api/v2/nodes/import/preview"},
	{endpointNodesImportCommit, "POST /api/v2/nodes/import/commit"},
	{endpointNodesSelected, "GET /api/v2/nodes/selected"},
	{endpointNodesSelect, "PUT /api/v2/nodes/selected"},
	{endpointNodePeerTunnelPeers, "GET /api/v2/nodes/peer-tunnel-peers"},
	{endpointNodesActive, "GET /api/v2/nodes/active"},
	{endpointNodeGet, "GET /api/v2/nodes/{id}"},
	{endpointNodePut, "PUT /api/v2/nodes/{id}"},
	{endpointNodeDelete, "DELETE /api/v2/nodes/{id}"},
	{endpointNodeUse, "POST /api/v2/nodes/{id}/use"},
	{endpointNodeStatuses, "POST /api/v2/nodes/status"},
	{endpointNodeSpeed, "POST /api/v2/nodes/{id}/speed"},
	{endpointNodeLatency, "POST /api/v2/nodes/{id}/latency"},
	{endpointNodeClose, "POST /api/v2/nodes/{id}/close"},
	{endpointNodeExtraInfo, "GET /api/v2/nodes/{id}/extra"},
	{endpointResolversGet, "GET /api/v2/resolvers"},
	{endpointHostEntries, "GET /api/v2/resolver/hosts/entries"},
	{endpointHostEntryPost, "POST /api/v2/resolver/hosts/entries"},
	{endpointHostEntryGet, "GET /api/v2/resolver/hosts/entries/{host}"},
	{endpointHostEntryPut, "PUT /api/v2/resolver/hosts/entries/{host}"},
	{endpointHostEntryDelete, "DELETE /api/v2/resolver/hosts/entries/{host}"},
	{endpointResolverTest, "POST /api/v2/resolvers/test"},
	{endpointResolverQueryTypes, "GET /api/v2/resolvers/query-types"},
	{endpointResolversPost, "POST /api/v2/resolvers"},
	{endpointResolverGet, "GET /api/v2/resolvers/{id}"},
	{endpointResolverPut, "PUT /api/v2/resolvers/{id}"},
	{endpointResolverDelete, "DELETE /api/v2/resolvers/{id}"},
	{endpointRouteActivation, "GET /api/v2/route/activation"},
	{endpointRouteApply, "POST /api/v2/route/apply"},
	{endpointRouteConfigGet, "GET /api/v2/route/config"},
	{endpointRouteConfigPut, "PUT /api/v2/route/config"},
	{endpointRouteGeoIPCountries, "GET /api/v2/route/geoip/countries"},
	{endpointRouteListsGet, "GET /api/v2/route/lists"},
	{endpointRouteListConfigGet, "GET /api/v2/route/lists/config"},
	{endpointRouteListConfigPut, "PUT /api/v2/route/lists/config"},
	{endpointRouteListRefresh, "POST /api/v2/route/lists/refresh"},
	{endpointRouteListActivation, "GET /api/v2/route/lists/activation"},
	{endpointRouteListsPost, "POST /api/v2/route/lists"},
	{endpointRouteListGet, "GET /api/v2/route/lists/{id}"},
	{endpointRouteListPut, "PUT /api/v2/route/lists/{id}"},
	{endpointRouteListDelete, "DELETE /api/v2/route/lists/{id}"},
	{endpointRouteRegistriesGet, "GET /api/v2/route/registries"},
	{endpointRouteRegistriesPost, "POST /api/v2/route/registries"},
	{endpointRouteRegistryCatalogs, "GET /api/v2/route/registries/catalogs"},
	{endpointRouteRegistryPut, "PUT /api/v2/route/registries/{id}"},
	{endpointRouteRegistryDelete, "DELETE /api/v2/route/registries/{id}"},
	{endpointMonitoringGet, "GET /api/v2/nodes/monitoring"},
	{endpointMonitoringPut, "PUT /api/v2/nodes/monitoring"},
	{endpointMonitoringNetwork, "PUT /api/v2/nodes/monitoring/network"},
	{endpointSelectorsGet, "GET /api/v2/outbound/selectors"},
	{endpointSelectorPut, "PUT /api/v2/outbound/selectors"},
	{endpointSelectorDelete, "DELETE /api/v2/outbound/selectors/{id}"},
	{endpointSelectorReferences, "GET /api/v2/outbound/selectors/{id}/references"},
	{endpointSelectorStatus, "GET /api/v2/outbound/selectors/{id}/status"},
	{endpointRouteRulesGet, "GET /api/v2/route/rules"},
	{endpointRouteRulesPost, "POST /api/v2/route/rules"},
	{endpointRouteRulesPriority, "POST /api/v2/route/rules/priority"},
	{endpointRouteRuleGet, "GET /api/v2/route/rules/{id}"},
	{endpointRouteRulePut, "PUT /api/v2/route/rules/{id}"},
	{endpointRouteRuleDelete, "DELETE /api/v2/route/rules/{id}"},
	{endpointRouteRulesTest, "POST /api/v2/route/rules/test"},
	{endpointRouteRulesBlockHistory, "GET /api/v2/route/rules/block-history"},
}

type handlerSet struct {
	values     map[endpointID]func(http.ResponseWriter, *http.Request) error
	operations map[endpointID]func(context.Context, []byte) (any, error)
}

func newHandlerSet(services Services) *handlerSet {
	handlers := &handlerSet{values: make(map[endpointID]func(http.ResponseWriter, *http.Request) error), operations: make(map[endpointID]func(context.Context, []byte) (any, error))}
	addFacadeRPCRoutes(handlers, services)
	addRouteRPCRoutes(handlers, services)
	addSelectorRPCRoutes(handlers, services)
	addRegistryRPCRoutes(handlers, services)
	addSubscriptionRPCRoutes(handlers, services)
	addNodeRPCRoutes(handlers, services)
	addResolverRPCRoutes(handlers, services)
	addInboundRPCRoutes(handlers, services)
	addSystemNetworkRPCRoutes(handlers, services)
	addGatewayRPCRoutes(handlers, services)
	addCertificateRPCRoutes(handlers, services)
	addDiagnosticRPCRoutes(handlers, services)
	return handlers
}

func (h *handlerSet) add(endpoint endpointID, handler func(http.ResponseWriter, *http.Request) error) {
	if _, exists := h.values[endpoint]; exists {
		panic(fmt.Sprintf("duplicate v2 handler %q", endpoint))
	}
	h.values[endpoint] = handler
}

func (h *handlerSet) addOperation(endpoint endpointID, operation func(context.Context, []byte) (any, error)) {
	h.operations[endpoint] = operation
}

func (h *handlerSet) handler(endpoint endpointID) func(http.ResponseWriter, *http.Request) error {
	handler, ok := h.values[endpoint]
	if !ok {
		panic(fmt.Sprintf("missing v2 handler %q", endpoint))
	}
	return handler
}
