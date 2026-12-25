package httpapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	contractbackup "github.com/Asutorufa/yuhaiin/pkg/contract/backup"
	contractconnection "github.com/Asutorufa/yuhaiin/pkg/contract/connection"
	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	contractsettings "github.com/Asutorufa/yuhaiin/pkg/contract/settings"
	contracttools "github.com/Asutorufa/yuhaiin/pkg/contract/tools"
	contractupdate "github.com/Asutorufa/yuhaiin/pkg/contract/update"
	"github.com/Asutorufa/yuhaiin/pkg/diagnostics"
	"github.com/Asutorufa/yuhaiin/pkg/frontend"
	managementpermission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/storage/sqlite/configbackup"
)

type rpcAPI struct{ services Services }

func addFacadeRPCRoutes(handlers *handlerSet, services Services) {
	api := rpcAPI{services: services}
	addRPCRoute(handlers, endpointInfo, api.info)
	addRPCRoute(handlers, endpointFrontendStatus, api.frontendStatus)
	addRPCRoute(handlers, endpointFrontendCheck, api.frontendCheck)
	addRPCRoute(handlers, endpointFrontendApply, api.frontendApply)
	addRPCRoute(handlers, endpointFrontendRollback, api.frontendRollback)
	addRPCRoute(handlers, endpointFrontendReset, api.frontendReset)
	addRPCRoute(handlers, endpointUpdateCheck, api.updateCheck)
	addRPCRoute(handlers, endpointUpdateApply, api.updateApply)
	addRPCRoute(handlers, endpointUpdateStatus, api.updateStatus)
	addRPCRoute(handlers, endpointUpdateHistory, api.updateHistory)
	addRPCRoute(handlers, endpointUpdateRollback, api.updateRollback)
	addRPCRoute(handlers, endpointUpdateCancel, api.updateCancel)
	addRPCRoute(handlers, endpointSettingsGet, api.settings)
	addRPCRoute(handlers, endpointSettingsPut, api.saveSettings)
	addRPCRoute(handlers, endpointBackupConfigGet, api.backupConfig)
	addRPCRoute(handlers, endpointBackupConfigPut, api.saveBackupConfig)
	addRPCRoute(handlers, endpointBackupRun, api.runBackup)
	addRPCRoute(handlers, endpointBackupRestore, api.restoreBackup)
	addRPCRoute(handlers, endpointRecoveryBackupStatus, api.recoveryBackups)
	addRPCRoute(handlers, endpointRecoveryBackupCreate, api.createRecoveryBackup)
	handlers.add(endpointRecoveryBackupDownload, recoveryBackupDownload(services))
	addRPCRoute(handlers, endpointRecoveryBackupDelete, api.deleteRecoveryBackup)
	addRPCRoute(handlers, endpointRecoveryBackupRetry, api.retryRecoveryBackup)
	addRPCRoute(handlers, endpointRecoveryBackupVerify, api.verifyRecoveryBackup)
	addRPCRoute(handlers, endpointRecoveryBackupRetrieve, api.retrieveRecoveryBackup)
	addRPCRoute(handlers, endpointRecoveryImportList, api.recoveryImports)
	handlers.add(endpointRecoveryImportUpload, recoveryImportUpload(services))
	addRPCRoute(handlers, endpointRecoveryImportPreview, api.previewRecoveryImport)
	addRPCRoute(handlers, endpointRecoveryImportDiscard, api.discardRecoveryImport)
	addRPCRoute(handlers, endpointRecoveryImportActivate, api.activateRecoveryImport)
	addRPCRoute(handlers, endpointRecoveryRestoreStatus, api.recoveryRestoreStatus)
	addRPCRoute(handlers, endpointToolsDiagnostics, api.diagnostics)
	addRPCRoute(handlers, endpointToolsInterfaces, api.interfaces)
	addRPCRoute(handlers, endpointToolsLicenses, api.licenses)
	handlers.add(endpointToolsLogs, toolsLogs(services))
	handlers.add(endpointToolsLogsV2, toolsLogs(services))
	addRPCRoute(handlers, endpointConnectionsTotal, api.totalFlow)
	addRPCRoute(handlers, endpointConnectionsTraffic, api.traffic)
	addRPCRoute(handlers, endpointConnectionsTelemetry, api.telemetry)
	addRPCRoute(handlers, endpointConnectionsStatistics, api.connectionStatistics)
	addRPCRoute(handlers, endpointConnectionsStatisticsReset, api.resetConnectionStatistics)
	handlers.add(endpointConnectionsEvents, connectionsEvents(services))
	addRPCRoute(handlers, endpointConnections, api.connections)
	addRPCRoute(handlers, endpointConnectionsTrace, api.connectionTrace)
	addRPCRoute(handlers, endpointConnectionsClose, api.closeConnections)
	addRPCRoute(handlers, endpointConnectionsFailedHistory, api.failedHistory)
	addRPCRoute(handlers, endpointConnectionsHistory, api.allHistory)
	addRPCRoute(handlers, endpointResolverResponsesGet, api.responseRules)
	addRPCRoute(handlers, endpointResolverResponsesPut, api.saveResponseRules)
	addRPCRoute(handlers, endpointResolverHostsGet, api.hosts)
	addRPCRoute(handlers, endpointResolverHostsPut, api.saveHosts)
	addRPCRoute(handlers, endpointResolverFakeDNSGet, api.fakeDNS)
	registerDNSHistoryRoutes(handlers, api)
	addRPCRoute(handlers, endpointFakeIPEntries, api.fakeIPEntries)
	addRPCRoute(handlers, endpointFakeIPEntryDelete, api.deleteFakeIPEntry)
	addRPCRoute(handlers, endpointResolverFakeDNSPut, api.saveFakeDNS)
	addRPCRoute(handlers, endpointResolverServerGet, api.resolverServer)
	addRPCRoute(handlers, endpointResolverServerPut, api.saveResolverServer)
}

func (a rpcAPI) info(ctx context.Context, _ *emptyRequest) (*contractsettings.Info, error) {
	if a.services.Settings == nil {
		return nil, unavailable("settings controller is unavailable")
	}
	return pointer(a.services.Settings.Info(ctx))
}

func (a rpcAPI) frontendStatus(ctx context.Context, _ *emptyRequest) (*frontend.Status, error) {
	if a.services.Frontend == nil {
		return nil, unavailable("frontend manager is unavailable")
	}
	value, err := a.services.Frontend.Status(ctx)
	return &value, err
}

func (a rpcAPI) frontendCheck(ctx context.Context, _ *emptyRequest) (*frontend.CheckResult, error) {
	if a.services.Frontend == nil {
		return nil, unavailable("frontend manager is unavailable")
	}
	value, err := a.services.Frontend.Check(ctx)
	return &value, err
}

func (a rpcAPI) frontendApply(ctx context.Context, request *frontend.ApplyRequest) (*frontend.Status, error) {
	if a.services.Frontend == nil {
		return nil, unavailable("frontend manager is unavailable")
	}
	value, err := a.services.Frontend.Apply(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) frontendRollback(ctx context.Context, _ *emptyRequest) (*frontend.Status, error) {
	if a.services.Frontend == nil {
		return nil, unavailable("frontend manager is unavailable")
	}
	value, err := a.services.Frontend.Rollback(ctx)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) frontendReset(ctx context.Context, _ *emptyRequest) (*frontend.Status, error) {
	if a.services.Frontend == nil {
		return nil, unavailable("frontend manager is unavailable")
	}
	value, err := a.services.Frontend.Reset(ctx)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) updateCheck(ctx context.Context, request *contractupdate.CheckRequest) (*contractupdate.CheckResult, error) {
	if a.services.Update == nil {
		return nil, unavailable("update controller is unavailable")
	}
	channel := request.Channel
	if channel == "" {
		channel = contractupdate.ChannelStable
		if request.IncludePrerelease {
			channel = contractupdate.ChannelBeta
		}
	}
	return pointer(a.services.Update.Check(ctx, channel))
}

func (a rpcAPI) updateApply(ctx context.Context, request *contractupdate.ApplyRequest) (*emptyResponse, error) {
	if a.services.Update == nil {
		return nil, unavailable("update controller is unavailable")
	}
	if request.Channel == "" {
		request.Channel = contractupdate.ChannelStable
		if request.IncludePrerelease {
			request.Channel = contractupdate.ChannelBeta
		}
	}
	if err := a.services.Update.Apply(ctx, *request); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) updateStatus(ctx context.Context, _ *emptyRequest) (*contractupdate.Status, error) {
	if a.services.Update == nil {
		return nil, unavailable("update controller is unavailable")
	}
	status := a.services.Update.Status(ctx)
	return &status, nil
}

func (a rpcAPI) updateHistory(ctx context.Context, _ *emptyRequest) (*contractupdate.HistoryResult, error) {
	if a.services.Update == nil {
		return nil, unavailable("update controller is unavailable")
	}
	return pointer(a.services.Update.History(ctx))
}

func (a rpcAPI) updateRollback(ctx context.Context, request *contractupdate.RollbackRequest) (*emptyResponse, error) {
	if a.services.Update == nil {
		return nil, unavailable("update controller is unavailable")
	}
	if err := a.services.Update.Rollback(ctx, *request); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) settings(ctx context.Context, _ *emptyRequest) (*contractsettings.Settings, error) {
	if a.services.Settings == nil {
		return nil, unavailable("settings controller is unavailable")
	}
	return pointer(a.services.Settings.Load(ctx))
}

func (a rpcAPI) saveSettings(ctx context.Context, request *contractsettings.Settings) (*contractsettings.Settings, error) {
	if a.services.Settings == nil {
		return nil, unavailable("settings controller is unavailable")
	}
	value, err := a.services.Settings.Save(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) backupConfig(ctx context.Context, _ *emptyRequest) (*contractbackup.Option, error) {
	if a.services.Backup == nil {
		return nil, unavailable("backup controller is unavailable")
	}
	return pointer(a.services.Backup.Get(ctx))
}

func (a rpcAPI) saveBackupConfig(ctx context.Context, request *contractbackup.Option) (*contractbackup.Option, error) {
	if a.services.Backup == nil {
		return nil, unavailable("backup controller is unavailable")
	}
	value, err := a.services.Backup.Save(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) runBackup(ctx context.Context, _ *emptyRequest) (*emptyResponse, error) {
	if a.services.Backup == nil {
		return nil, unavailable("backup controller is unavailable")
	}
	if err := a.services.Backup.Run(ctx); err != nil {
		if errors.Is(err, configbackup.ErrPrivateSourceURL) {
			return nil, &rpcError{status: http.StatusConflict, code: "private_configuration_url", message: configbackup.ErrPrivateSourceURL.Error()}
		}
		return nil, err
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) restoreBackup(ctx context.Context, request *contractbackup.RestoreOption) (*emptyResponse, error) {
	if a.services.Backup == nil {
		return nil, unavailable("backup controller is unavailable")
	}
	if err := a.services.Backup.Restore(ctx, *request); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) interfaces(ctx context.Context, _ *emptyRequest) (*contracttools.Interfaces, error) {
	if a.services.Tools == nil {
		return nil, unavailable("tools controller is unavailable")
	}
	return pointer(a.services.Tools.Interfaces(ctx))
}

func (a rpcAPI) licenses(ctx context.Context, _ *emptyRequest) (*contracttools.Licenses, error) {
	if a.services.Tools == nil {
		return nil, unavailable("tools controller is unavailable")
	}
	return pointer(a.services.Tools.Licenses(ctx))
}

func (a rpcAPI) totalFlow(ctx context.Context, _ *emptyRequest) (*contractconnection.TotalFlow, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	return pointer(a.services.Connections.Total(ctx))
}

type trafficRequest struct {
	Interval string `json:"interval"`
	From     string `json:"from"`
	To       string `json:"to"`
}

func (a rpcAPI) traffic(ctx context.Context, request *trafficRequest) (*contractconnection.TrafficSeries, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	interval := request.Interval
	if interval == "" {
		interval = "hour"
	}
	from, err := time.Parse(time.RFC3339, request.From)
	if err != nil {
		return nil, badRequest(errors.New("from must be an RFC3339 timestamp"))
	}
	to, err := time.Parse(time.RFC3339, request.To)
	if err != nil {
		return nil, badRequest(errors.New("to must be an RFC3339 timestamp"))
	}
	if !from.Before(to) {
		return nil, badRequest(errors.New("from must be before to"))
	}
	return pointer(a.services.Connections.Traffic(ctx, interval, from, to))
}

type telemetryRequest struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Limit int    `json:"limit"`
}

func (a rpcAPI) telemetry(ctx context.Context, request *telemetryRequest) (*contractconnection.TelemetrySummary, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	from, err := time.Parse(time.RFC3339, request.From)
	if err != nil {
		return nil, badRequest(errors.New("from must be an RFC3339 timestamp"))
	}
	to, err := time.Parse(time.RFC3339, request.To)
	if err != nil {
		return nil, badRequest(errors.New("to must be an RFC3339 timestamp"))
	}
	if !from.Before(to) {
		return nil, badRequest(errors.New("from must be before to"))
	}
	limit := request.Limit
	if limit == 0 {
		limit = 8
	}
	if limit < 1 || limit > 50 {
		return nil, badRequest(errors.New("limit must be between 1 and 50"))
	}
	return pointer(a.services.Connections.Telemetry(ctx, from, to, limit))
}

func (a rpcAPI) connectionStatistics(ctx context.Context, _ *emptyRequest) (*contractconnection.Statistics, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	return pointer(a.services.Connections.Statistics(ctx))
}

func (a rpcAPI) resetConnectionStatistics(ctx context.Context, _ *emptyRequest) (*emptyResponse, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	if err := a.services.Connections.ResetStatistics(ctx); err != nil {
		return nil, err
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) connections(ctx context.Context, _ *emptyRequest) (*contractconnection.Connections, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	return pointer(a.services.Connections.List(ctx))
}

func (a rpcAPI) connectionTrace(ctx context.Context, request *contractconnection.MatchTraceRequest) (*contractconnection.MatchTraceResponse, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	id, err := strconv.ParseUint(request.ID, 10, 64)
	if err != nil || id == 0 {
		return nil, badRequest(errors.New("invalid connection id"))
	}
	trace, err := a.services.Connections.MatchTrace(ctx, id, request.RuleIndex)
	if err != nil {
		return nil, notFound(err)
	}
	return &trace, nil
}

func (a rpcAPI) closeConnections(ctx context.Context, request *contractconnection.CloseRequest) (*emptyResponse, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	ids, err := parseUint64IDs(request.IDs)
	if err != nil {
		return nil, badRequest(err)
	}
	if err := a.services.Connections.Close(ctx, ids); err != nil {
		return nil, err
	}
	return &emptyResponse{}, nil
}

func (a rpcAPI) failedHistory(ctx context.Context, _ *emptyRequest) (*contractconnection.FailedHistoryList, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	return pointer(a.services.Connections.FailedHistory(ctx))
}

func (a rpcAPI) allHistory(ctx context.Context, _ *emptyRequest) (*contractconnection.AllHistoryList, error) {
	if a.services.Connections == nil {
		return nil, unavailable("connections controller is unavailable")
	}
	return pointer(a.services.Connections.AllHistory(ctx))
}

func (a rpcAPI) hosts(ctx context.Context, _ *emptyRequest) (*contractresolver.Hosts, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver controller is unavailable")
	}
	return pointer(a.services.ResolverConfig.Hosts(ctx))
}

func (a rpcAPI) saveHosts(ctx context.Context, request *contractresolver.Hosts) (*contractresolver.Hosts, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver controller is unavailable")
	}
	value, err := a.services.ResolverConfig.SaveHosts(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func (a rpcAPI) fakeDNS(ctx context.Context, _ *emptyRequest) (*contractresolver.FakeDNS, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver controller is unavailable")
	}
	return pointer(a.services.ResolverConfig.FakeDNS(ctx))
}

func (a rpcAPI) saveFakeDNS(ctx context.Context, request *contractresolver.FakeDNS) (*contractresolver.FakeDNS, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver controller is unavailable")
	}
	if err := a.authorizeFakeDNSListRefs(ctx, *request); err != nil {
		return nil, err
	}
	value, err := a.services.ResolverConfig.SaveFakeDNS(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

// authorizeFakeDNSListRefs requires routes:read to change which shared lists
// FakeDNS uses: list contents are routing data, and a reference blocks
// deleting the list.
func (a rpcAPI) authorizeFakeDNSListRefs(ctx context.Context, next contractresolver.FakeDNS) error {
	if allowed, authenticated := managementpermission.Granted(ctx, managementpermission.RoutesRead); allowed || !authenticated {
		return nil
	}
	current, err := a.services.ResolverConfig.FakeDNS(ctx)
	if err != nil {
		return badRequest(err)
	}
	// nil keeps the stored references, so it is never a change.
	unchanged := func(current, next []string) bool { return next == nil || slices.Equal(current, next) }
	if unchanged(current.WhitelistListIDs, next.WhitelistListIDs) && unchanged(current.SkipCheckListIDs, next.SkipCheckListIDs) {
		return nil
	}
	return &rpcError{status: http.StatusForbidden, code: "permission_denied", message: "changing the shared lists used by FakeDNS requires " + string(managementpermission.RoutesRead)}
}

func (a rpcAPI) resolverServer(ctx context.Context, _ *emptyRequest) (*contractresolver.Server, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver controller is unavailable")
	}
	return pointer(a.services.ResolverConfig.Server(ctx))
}

func (a rpcAPI) saveResolverServer(ctx context.Context, request *contractresolver.Server) (*contractresolver.Server, error) {
	if a.services.ResolverConfig == nil {
		return nil, unavailable("resolver controller is unavailable")
	}
	value, err := a.services.ResolverConfig.SaveServer(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}

func pointer[T any](value T, err error) (*T, error) {
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func (a rpcAPI) diagnostics(ctx context.Context, request *contracttools.DiagnosticRequest) (*contracttools.DiagnosticReport, error) {
	if a.services.Diagnostics == nil {
		return nil, unavailable("diagnostics controller is unavailable")
	}
	report, err := a.services.Diagnostics.Run(ctx, *request)
	if errors.Is(err, diagnostics.ErrInvalidHost) {
		return nil, badRequest(err)
	}
	if errors.Is(err, diagnostics.ErrBusy) {
		return nil, &rpcError{status: http.StatusTooManyRequests, code: "busy", message: err.Error()}
	}
	return &report, err
}

func (a rpcAPI) updateCancel(ctx context.Context, request *updateCancelRequest) (*emptyResponse, error) {
	owner, ok := a.services.Update.(UpdateCanceller)
	if !ok {
		return nil, unavailable("protected update cancellation is unavailable")
	}
	if !request.Confirm {
		return nil, badRequest(errors.New("update cancellation requires confirmation"))
	}
	if err := owner.Cancel(ctx, request.ID); err != nil {
		return nil, badRequest(err)
	}
	return &emptyResponse{}, nil
}

type updateCancelRequest struct {
	ID      string `json:"id"`
	Confirm bool   `json:"confirm"`
}
