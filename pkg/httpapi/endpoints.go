package httpapi

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

// endpoint is one management action. Every endpoint is an operation that HTTP
// serves at POST /api/v2/rpc/{name}, except the streams, which have their own
// pattern and no operation.
type endpoint struct {
	name       string
	pattern    string
	permission permission.Permission
	secrets    SecretAccess
	bodyLimit  int64

	operation func(rpcAPI, context.Context, []byte) (any, error)
	serve     func(rpcAPI, http.ResponseWriter, *http.Request) error
}

// SecretAccess is the secret authority that an endpoint needs in addition to its
// permission. The identity middleware checks it and records it before the call,
// because these endpoints bypass the redaction and merging of typed secrets.
type SecretAccess uint8

const (
	// SecretTyped leaves secrets to the operation's own typed handling.
	SecretTyped SecretAccess = iota
	// SecretReveal returns raw secret data.
	SecretReveal
	// SecretManage replaces secret material.
	SecretManage
	// SecretExecute replaces secrets and executable configuration.
	SecretExecute
)

// rpc declares a JSON operation.
func rpc[Request, Response any](name string, required permission.Permission, handler func(rpcAPI, context.Context, *Request) (*Response, error)) endpoint {
	return endpoint{name: name, pattern: "POST /api/v2/rpc/" + name, permission: required, operation: func(api rpcAPI, ctx context.Context, body []byte) (any, error) {
		var request Request
		if err := json.Unmarshal(body, &request); err != nil {
			return nil, badRequest(fmt.Errorf("decode request json failed: %w", err))
		}
		response, err := handler(api, ctx, &request)
		if err != nil {
			return nil, err
		}
		return redactResponse(ctx, response)
	}}
}

// stream declares an HTTP-only endpoint whose body is not a JSON document.
func stream(name, pattern string, required permission.Permission, handler func(rpcAPI, http.ResponseWriter, *http.Request) error) endpoint {
	return endpoint{name: name, pattern: pattern, permission: required, serve: handler}
}

func (e endpoint) maxBody(limit int64) endpoint {
	e.bodyLimit = limit
	return e
}

func (e endpoint) secret(access SecretAccess) endpoint {
	e.secrets = access
	return e
}

func (e endpoint) invoke(ctx context.Context, api rpcAPI, body []byte) (any, error) {
	if e.bodyLimit > 0 && int64(len(body)) > e.bodyLimit {
		return nil, badRequest(errors.New("request is too large"))
	}
	return e.operation(api, ctx, body)
}

func (e endpoint) serveHTTP(api rpcAPI, w http.ResponseWriter, r *http.Request) error {
	if e.serve != nil {
		return e.serve(api, w, r)
	}
	if e.bodyLimit > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, e.bodyLimit)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return writeRPCError(w, badRequest(fmt.Errorf("read request failed: %w", err)))
	}
	response, err := e.invoke(r.Context(), api, body)
	if err != nil {
		return writeRPCError(w, err)
	}
	return writeJSON(w, http.StatusOK, response)
}

// endpoints is the whole management API. A POST is often a read operation, and
// seemingly harmless diagnostics can start network IO or expose process memory,
// so every endpoint states its permission here.
var endpoints = []endpoint{
	rpc("logs.recent", permission.Diagnostics, rpcAPI.recentLogs),

	rpc("runtime.stats", permission.MetricsRead, rpcAPI.runtimeStats),

	rpc("profiler.sessions", permission.Diagnostics, rpcAPI.profilerSessions),
	rpc("profiler.start", permission.Diagnostics, rpcAPI.startProfile),
	rpc("profiler.delete", permission.Diagnostics, rpcAPI.deleteProfile),
	rpc("profiler.analyze", permission.Diagnostics, rpcAPI.analyzeProfile),

	rpc("certificates.list", permission.CertificatesRead, rpcAPI.certificates),

	rpc("certificate.save", permission.CertificatesManage, rpcAPI.saveCertificate).maxBody(128 << 10),
	rpc("certificate.delete", permission.CertificatesManage, rpcAPI.deleteCertificate).maxBody(1 << 10),
	rpc("certificate.renew", permission.CertificatesManage, rpcAPI.renewCertificate).maxBody(1 << 10),
	rpc("certificate.provider.save", permission.CertificatesManage, rpcAPI.saveCertificateProvider).maxBody(8 << 10),
	rpc("certificate.provider.delete", permission.CertificatesManage, rpcAPI.deleteCertificateProvider).maxBody(1 << 10),

	rpc("gateway.filters.refresh", permission.GatewayWrite, rpcAPI.refreshGatewayFilter),
	rpc("gateway.workspace.get", permission.GatewayRead, rpcAPI.gatewayWorkspace),
	rpc("gateway.workspace.put", permission.GatewayWrite, rpcAPI.saveGatewayWorkspace),
	rpc("gateway.status", permission.GatewayRead, rpcAPI.gatewayStatus),
	rpc("gateway.statistics.reset", permission.GatewayWrite, rpcAPI.resetGatewayStatistics),
	rpc("gateway.statistics", permission.GatewayRead, rpcAPI.gatewayStatistics),
	rpc("gateway.test", permission.Diagnostics, rpcAPI.testGateway),
	rpc("gateway.ca.status", permission.GatewayRead, rpcAPI.gatewayCA),
	rpc("gateway.ca.generate", permission.GatewayWrite, rpcAPI.generateGatewayCA).secret(SecretManage),
	rpc("gateway.ca.import", permission.GatewayWrite, rpcAPI.importGatewayCA).secret(SecretManage),

	rpc("info", permission.SettingsRead, rpcAPI.info),

	rpc("frontend.status", permission.SettingsRead, rpcAPI.frontendStatus),
	rpc("frontend.check", permission.UpdateManage, rpcAPI.frontendCheck),
	rpc("frontend.apply", permission.UpdateManage, rpcAPI.frontendApply),
	rpc("frontend.rollback", permission.UpdateManage, rpcAPI.frontendRollback),
	rpc("frontend.reset", permission.UpdateManage, rpcAPI.frontendReset),

	rpc("update.check", permission.UpdateManage, rpcAPI.updateCheck),
	rpc("update.apply", permission.UpdateManage, rpcAPI.updateApply).maxBody(4 << 10),
	rpc("update.status", permission.UpdateManage, rpcAPI.updateStatus),
	rpc("update.history", permission.UpdateManage, rpcAPI.updateHistory),
	rpc("update.rollback", permission.UpdateManage, rpcAPI.updateRollback).maxBody(4 << 10),
	rpc("update.cancel", permission.UpdateManage, rpcAPI.updateCancel).maxBody(4 << 10),

	rpc("settings.get", permission.SettingsRead, rpcAPI.settings),
	rpc("settings.put", permission.SettingsWrite, rpcAPI.saveSettings),

	rpc("backup.config.get", permission.BackupManage, rpcAPI.backupConfig),
	rpc("backup.config.put", permission.BackupManage, rpcAPI.saveBackupConfig),
	rpc("backup.recovery.status", permission.BackupManage, rpcAPI.recoveryBackups),
	rpc("backup.recovery.create", permission.BackupManage, rpcAPI.createRecoveryBackup),
	stream("backup.recovery.download", "GET /api/v2/backup/recovery/{id}/download", permission.BackupManage, rpcAPI.recoveryBackupDownload),
	rpc("backup.recovery.delete", permission.BackupManage, rpcAPI.deleteRecoveryBackup),
	rpc("backup.recovery.retry", permission.BackupManage, rpcAPI.retryRecoveryBackup),
	rpc("backup.recovery.verify", permission.BackupManage, rpcAPI.verifyRecoveryBackup).maxBody(16 << 10),
	rpc("backup.recovery.retrieve", permission.BackupManage, rpcAPI.retrieveRecoveryBackup).maxBody(4 << 10),
	rpc("backup.recovery.imports", permission.BackupManage, rpcAPI.recoveryImports),
	stream("backup.recovery.import.upload", "POST /api/v2/backup/recovery/imports", permission.BackupManage, rpcAPI.recoveryImportUpload),
	rpc("backup.recovery.import.preview", permission.BackupManage, rpcAPI.previewRecoveryImport).maxBody(16 << 10),
	rpc("backup.recovery.import.discard", permission.BackupManage, rpcAPI.discardRecoveryImport),
	rpc("backup.recovery.import.activate", permission.BackupManage, rpcAPI.activateRecoveryImport).maxBody(16 << 10).secret(SecretExecute),
	rpc("backup.recovery.restore.status", permission.BackupManage, rpcAPI.recoveryRestoreStatus),

	rpc("tools.diagnostics", permission.Diagnostics, rpcAPI.diagnostics),
	rpc("tools.interfaces", permission.SettingsRead, rpcAPI.interfaces),
	rpc("tools.licenses", permission.SettingsRead, rpcAPI.licenses),
	stream("tools.logs", "GET /api/v2/tools/logs", permission.Diagnostics, rpcAPI.toolsLogs).secret(SecretReveal),
	stream("tools.logs.v2", "GET /api/v2/tools/logs/v2", permission.Diagnostics, rpcAPI.toolsLogs).secret(SecretReveal),

	rpc("connections.total", permission.ConnectionsRead, rpcAPI.totalFlow),
	rpc("connections.traffic", permission.ConnectionsRead, rpcAPI.traffic),
	rpc("connections.telemetry", permission.ConnectionsRead, rpcAPI.telemetry),
	rpc("connections.statistics", permission.ConnectionsRead, rpcAPI.connectionStatistics),
	rpc("connections.statistics.reset", permission.ConnectionsWrite, rpcAPI.resetConnectionStatistics),
	stream("connections.events", "GET /api/v2/connections/events", permission.ConnectionsRead, rpcAPI.connectionsEvents),
	rpc("connections", permission.ConnectionsRead, rpcAPI.connections),
	rpc("connections.trace", permission.ConnectionsRead, rpcAPI.connectionTrace),
	rpc("connections.close", permission.ConnectionsWrite, rpcAPI.closeConnections),
	rpc("connections.failed_history", permission.ConnectionsRead, rpcAPI.failedHistory),
	rpc("connections.history", permission.ConnectionsRead, rpcAPI.allHistory),

	rpc("resolver.responses.get", permission.ResolverRead, rpcAPI.responseRules),
	rpc("resolver.responses.put", permission.ResolverWrite, rpcAPI.saveResponseRules),
	rpc("resolver.hosts.get", permission.ResolverRead, rpcAPI.hosts),
	rpc("resolver.hosts.put", permission.ResolverWrite, rpcAPI.saveHosts),
	rpc("resolver.fakedns.get", permission.ResolverRead, rpcAPI.fakeDNS),
	rpc("resolver.fakedns.put", permission.ResolverWrite, rpcAPI.saveFakeDNS),
	rpc("resolver.server.get", permission.ResolverRead, rpcAPI.resolverServer),
	rpc("resolver.server.put", permission.ResolverWrite, rpcAPI.saveResolverServer),

	rpc("dns.history.list", permission.DNSHistoryRead, rpcAPI.dnsHistoryList),
	rpc("dns.history.stats", permission.DNSHistoryRead, rpcAPI.dnsHistoryStats),
	rpc("dns.history.settings.get", permission.DNSHistoryRead, rpcAPI.dnsHistorySettings),
	rpc("dns.history.settings.put", permission.DNSHistoryWrite, rpcAPI.saveDNSHistorySettings),
	rpc("dns.history.get", permission.DNSHistoryRead, rpcAPI.dnsHistoryGet),
	rpc("dns.history.clear", permission.DNSHistoryWrite, rpcAPI.dnsHistoryClear),

	rpc("resolver.fakeip.entries", permission.ResolverRead, rpcAPI.fakeIPEntries),
	rpc("resolver.fakeip.entry.delete", permission.ResolverWrite, rpcAPI.deleteFakeIPEntry),
	rpc("resolver.cache.get", permission.ResolverRead, rpcAPI.resolverCache),
	rpc("resolver.cache.delete", permission.ResolverWrite, rpcAPI.clearResolverCache),

	rpc("subscriptions.get", permission.NodesRead, rpcAPI.subscriptions),
	rpc("subscriptions.put", permission.NodesWrite, rpcAPI.saveSubscriptions),
	rpc("subscriptions.delete", permission.NodesWrite, rpcAPI.deleteSubscriptions),
	rpc("subscriptions.update", permission.NodesWrite, rpcAPI.updateSubscriptions),

	rpc("share.feeds", permission.NodesRead, rpcAPI.shareFeeds),
	rpc("share.feed.create", permission.NodesWrite, rpcAPI.createShareFeed),
	rpc("share.feed.preview", permission.NodesRead, rpcAPI.previewShareFeed),
	rpc("share.feed.put", permission.NodesWrite, rpcAPI.updateShareFeed),
	rpc("share.feed.delete", permission.NodesWrite, rpcAPI.deleteShareFeed),
	rpc("share.feed.rotate", permission.NodesWrite, rpcAPI.rotateShareFeed),

	rpc("inbounds.config.get", permission.InboundsRead, rpcAPI.inboundConfig),

	rpc("traffic_control.get", permission.SettingsRead, rpcAPI.trafficControl),
	rpc("traffic_control.status", permission.SettingsRead, rpcAPI.trafficControlStatus),
	rpc("traffic_control.put", permission.SettingsWrite, rpcAPI.saveTrafficControl),

	rpc("inbounds.config.put", permission.InboundsWrite, rpcAPI.saveInboundConfig),
	rpc("inbounds.get", permission.InboundsRead, rpcAPI.inbounds),

	rpc("inbound.capabilities", permission.InboundsRead, rpcAPI.inboundCapabilities),

	rpc("systemNetwork.config.get", permission.SettingsRead, rpcAPI.systemNetworkConfig),
	rpc("systemNetwork.config.put", permission.SettingsWrite, rpcAPI.saveSystemNetwork).maxBody(4 << 20),
	rpc("systemNetwork.status", permission.SettingsRead, rpcAPI.systemNetworkStatus),
	rpc("systemNetwork.interfaces", permission.SettingsRead, rpcAPI.systemNetworkInterfaces),
	rpc("systemNetwork.preview", permission.SettingsRead, rpcAPI.previewSystemNetwork).maxBody(4 << 20),
	rpc("systemNetwork.routes", permission.SettingsRead, rpcAPI.systemNetworkRoutes),
	rpc("systemNetwork.outbound", permission.SettingsRead, rpcAPI.systemNetworkOutbound),
	rpc("systemNetwork.protection.get", permission.SettingsRead, rpcAPI.networkProtection),
	rpc("systemNetwork.protection.put", permission.SettingsWrite, rpcAPI.saveNetworkProtection).maxBody(4 << 10),
	rpc("systemNetwork.protection.rules", permission.SettingsRead, rpcAPI.networkProtectionRules),

	rpc("inbounds.post", permission.InboundsWrite, rpcAPI.createInbound),
	rpc("inbounds.status", permission.InboundsRead, rpcAPI.inboundStatuses),

	rpc("inbound.lan_link.invite", permission.InboundsWrite, rpcAPI.createLANLinkInvitation),
	rpc("inbound.lan_link.revoke", permission.InboundsWrite, rpcAPI.revokeLANLinkClient),
	rpc("inbound.lan_link.clients", permission.InboundsRead, rpcAPI.lanLinkClients),
	rpc("inbound.lan_link.action", permission.InboundsWrite, rpcAPI.updateLANLinkClient),
	rpc("inbound.lan_link.networks", permission.InboundsRead, rpcAPI.lanLinkNetworks),
	rpc("inbound.events", permission.InboundsRead, rpcAPI.inboundEvents),
	rpc("inbound.retry", permission.InboundsWrite, rpcAPI.retryInbound),
	rpc("inbound.get", permission.InboundsRead, rpcAPI.inbound),
	rpc("inbound.put", permission.InboundsWrite, rpcAPI.saveInbound),
	rpc("inbound.delete", permission.InboundsWrite, rpcAPI.deleteInbound),

	rpc("nodes.get", permission.NodesRead, rpcAPI.nodes),
	rpc("nodes.groups", permission.NodesRead, rpcAPI.nodeGroups),
	rpc("nodes.post", permission.NodesWrite, rpcAPI.saveNode),
	rpc("nodes.import.preview", permission.NodesWrite, rpcAPI.previewNodeImport),
	rpc("nodes.import.commit", permission.NodesWrite, rpcAPI.commitNodeImport),
	rpc("nodes.selected", permission.NodesRead, rpcAPI.selectedNodes),
	rpc("nodes.select", permission.NodesWrite, rpcAPI.selectNodes),
	rpc("nodes.peer_tunnel_peers", permission.NodesRead, rpcAPI.peerTunnelPeers),
	rpc("nodes.active", permission.NodesRead, rpcAPI.activeNodes),

	rpc("node.get", permission.NodesRead, rpcAPI.node),
	rpc("node.put", permission.NodesWrite, rpcAPI.saveNode),
	rpc("node.delete", permission.NodesWrite, rpcAPI.deleteNode),
	rpc("node.use", permission.NodesWrite, rpcAPI.useNode),

	rpc("nodes.status", permission.NodesRead, rpcAPI.nodeStatuses),

	rpc("node.speed", permission.NodesWrite, rpcAPI.nodeSpeed),
	rpc("node.latency", permission.NodesWrite, rpcAPI.nodeLatency),
	rpc("node.close", permission.NodesWrite, rpcAPI.closeNode),
	rpc("node.extra", permission.NodesRead, rpcAPI.nodeExtraInfo),

	rpc("resolvers.get", permission.ResolverRead, rpcAPI.resolvers),

	rpc("resolver.hosts.entries", permission.ResolverRead, rpcAPI.hostEntries),
	rpc("resolver.hosts.entry.post", permission.ResolverWrite, rpcAPI.createHostEntry),
	rpc("resolver.hosts.entry.get", permission.ResolverRead, rpcAPI.hostEntry),
	rpc("resolver.hosts.entry.put", permission.ResolverWrite, rpcAPI.saveHostEntry),
	rpc("resolver.hosts.entry.delete", permission.ResolverWrite, rpcAPI.deleteHostEntry),
	rpc("resolver.test", permission.ResolverWrite, rpcAPI.testResolver),
	rpc("resolver.query_types", permission.ResolverRead, rpcAPI.resolverQueryTypes),

	rpc("resolvers.post", permission.ResolverWrite, rpcAPI.saveResolver),

	rpc("resolver.get", permission.ResolverRead, rpcAPI.resolver),
	rpc("resolver.put", permission.ResolverWrite, rpcAPI.saveResolver),
	rpc("resolver.delete", permission.ResolverWrite, rpcAPI.deleteResolver),

	rpc("route.activation", permission.RoutesRead, rpcAPI.routeActivation),
	rpc("route.apply", permission.RoutesWrite, rpcAPI.applyRoute),
	rpc("route.config.get", permission.RoutesRead, rpcAPI.routeConfig),
	rpc("route.config.put", permission.RoutesWrite, rpcAPI.saveRouteConfig),
	rpc("route.geoip.countries", permission.RoutesRead, rpcAPI.geoIPCountries),
	rpc("route.lists.get", permission.RoutesRead, rpcAPI.routeLists),
	rpc("route.lists.config.get", permission.RoutesRead, rpcAPI.routeListConfig),
	rpc("route.lists.config.put", permission.RoutesWrite, rpcAPI.saveRouteListConfig),
	rpc("route.lists.refresh", permission.RoutesWrite, rpcAPI.refreshRouteLists),
	rpc("route.lists.activation", permission.RoutesRead, rpcAPI.routeListActivation),
	rpc("route.lists.post", permission.RoutesWrite, rpcAPI.createRouteList),
	rpc("route.list.get", permission.RoutesRead, rpcAPI.routeList),
	rpc("route.list.put", permission.RoutesWrite, rpcAPI.saveRouteList),
	rpc("route.list.delete", permission.RoutesWrite, rpcAPI.deleteRouteList),
	rpc("route.registries.get", permission.RoutesRead, rpcAPI.routeRegistries),
	rpc("route.registries.post", permission.RoutesWrite, rpcAPI.createRouteRegistry),
	rpc("route.registries.catalogs", permission.RoutesWrite, rpcAPI.routeRegistryCatalogs),
	rpc("route.registry.put", permission.RoutesWrite, rpcAPI.saveRouteRegistry),
	rpc("route.registry.delete", permission.RoutesWrite, rpcAPI.deleteRouteRegistry),

	rpc("node.monitoring.get", permission.NodesRead, rpcAPI.monitoringGet),
	rpc("node.monitoring.put", permission.NodesWrite, rpcAPI.monitoringPut),
	rpc("node.monitoring.network.put", permission.NodesWrite, rpcAPI.monitoringNetwork),

	rpc("outbound.selectors.get", permission.NodesRead, rpcAPI.selectors),
	rpc("outbound.selector.put", permission.NodesWrite, rpcAPI.saveSelector),
	rpc("outbound.selector.delete", permission.NodesWrite, rpcAPI.deleteSelector),
	rpc("outbound.selector.references", permission.NodesRead, rpcAPI.selectorReferences),
	rpc("outbound.selector.status", permission.NodesRead, rpcAPI.selectorStatus),

	rpc("route.rules.get", permission.RoutesRead, rpcAPI.routeRules),
	rpc("route.rules.post", permission.RoutesWrite, rpcAPI.createRouteRule),
	rpc("route.rules.priority", permission.RoutesWrite, rpcAPI.changeRouteRulePriority),
	rpc("route.rule.get", permission.RoutesRead, rpcAPI.routeRule),
	rpc("route.rule.put", permission.RoutesWrite, rpcAPI.saveRouteRule),
	rpc("route.rule.delete", permission.RoutesWrite, rpcAPI.deleteRouteRule),
	rpc("route.rules.test", permission.RoutesRead, rpcAPI.testRouteRule),
	rpc("route.rules.block_history", permission.RoutesRead, rpcAPI.routeBlockHistory),
}

var endpointsByName = func() map[string]endpoint {
	byName := make(map[string]endpoint, len(endpoints))
	for _, endpoint := range endpoints {
		byName[endpoint.name] = endpoint
	}
	return byName
}()

var secretAccessByPattern = func() map[string]SecretAccess {
	byPattern := make(map[string]SecretAccess)
	for _, endpoint := range endpoints {
		if endpoint.secrets != SecretTyped {
			byPattern[endpoint.pattern] = endpoint.secrets
		}
	}
	return byPattern
}()

// ManagementPermissions maps every registered HTTP pattern to its permission. It
// omits the unauthenticated OPTIONS preflight, which cannot invoke an action.
func ManagementPermissions() map[string]permission.Permission {
	out := make(map[string]permission.Permission, len(endpoints))
	for _, endpoint := range endpoints {
		out[endpoint.pattern] = endpoint.permission
	}
	return out
}

// PatternSecretAccess returns the secret authority that pattern needs.
func PatternSecretAccess(pattern string) SecretAccess { return secretAccessByPattern[pattern] }
