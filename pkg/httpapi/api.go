package httpapi

import (
	"context"
	"io"
	"strings"
	"time"

	contractbackup "github.com/Asutorufa/yuhaiin/pkg/contract/backup"
	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	contractconnection "github.com/Asutorufa/yuhaiin/pkg/contract/connection"
	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	contractsettings "github.com/Asutorufa/yuhaiin/pkg/contract/settings"
	contracttools "github.com/Asutorufa/yuhaiin/pkg/contract/tools"
	contractupdate "github.com/Asutorufa/yuhaiin/pkg/contract/update"
	"github.com/Asutorufa/yuhaiin/pkg/frontend"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

type SettingsController interface {
	Info(context.Context) (contractsettings.Info, error)
	Load(context.Context) (contractsettings.Settings, error)
	Save(context.Context, contractsettings.Settings) (contractsettings.Settings, error)
}
type BackupController interface {
	Get(context.Context) (contractbackup.Option, error)
	Save(context.Context, contractbackup.Option) (contractbackup.Option, error)

	RecoveryBackups(context.Context) (contractrecovery.BackupStatus, error)
	CreateRecoveryBackup(context.Context, contractrecovery.BackupRequest) (contractrecovery.Backup, error)
	OpenRecoveryBackup(context.Context, string) (io.ReadSeekCloser, contractrecovery.Backup, error)
	DeleteRecoveryBackup(context.Context, string) error
	RetryRecoveryBackup(context.Context, string) error
	VerifyRecoveryBackup(context.Context, contractrecovery.VerifyRequest) (contractrecovery.Manifest, error)
	RetrieveRecoveryBackup(context.Context, contractrecovery.RetrieveRequest) (contractrecovery.Backup, error)

	RecoveryImports(context.Context) ([]contractrecovery.Import, error)
	UploadRecoveryImport(context.Context, io.ReadCloser, int64) (contractrecovery.Import, error)
	PreviewRecoveryImport(context.Context, contractrecovery.ImportPreviewRequest) (contractrecovery.Import, error)
	DiscardRecoveryImport(context.Context, string) error
	ActivateRecoveryImport(context.Context, contractrecovery.ImportActivateRequest) (contractrecovery.Import, error)
	RecoveryRestoreStatus(context.Context) (contractrecovery.RestoreStatus, error)
}
type DiagnosticsController interface {
	Run(context.Context, contracttools.DiagnosticRequest) (contracttools.DiagnosticReport, error)
}

type ToolsController interface {
	Interfaces(context.Context) (contracttools.Interfaces, error)
	Licenses(context.Context) (contracttools.Licenses, error)
	TailLogs(context.Context, func(contracttools.LogBatch) error) error
	RecentLogs(context.Context, contracttools.LogQuery) (contracttools.RecentLogs, error)
}
type UpdateController interface {
	Check(context.Context, string) (contractupdate.CheckResult, error)
	Apply(context.Context, contractupdate.ApplyRequest) error
	Status(context.Context) contractupdate.Status
	History(context.Context) (contractupdate.HistoryResult, error)
	Rollback(context.Context, contractupdate.RollbackRequest) error
	Cancel(context.Context, string) error
}
type FrontendController interface {
	Status(context.Context) (frontend.Status, error)
	Check(context.Context) (frontend.CheckResult, error)
	Apply(context.Context, frontend.ApplyRequest) (frontend.Status, error)
	Rollback(context.Context) (frontend.Status, error)
	Reset(context.Context) (frontend.Status, error)
}

type ConnectionMonitor interface {
	Total(context.Context) (contractconnection.TotalFlow, error)
	Traffic(context.Context, string, time.Time, time.Time) (contractconnection.TrafficSeries, error)
	Telemetry(context.Context, time.Time, time.Time, int) (contractconnection.TelemetrySummary, error)
	Statistics(context.Context) (contractconnection.Statistics, error)
	ResetStatistics(context.Context) error
	List(context.Context) (contractconnection.Connections, error)
	MatchTrace(context.Context, uint64, int) (contractconnection.MatchTraceResponse, error)
	Close(context.Context, []uint64) error
	FailedHistory(context.Context) (contractconnection.FailedHistoryList, error)
	AllHistory(context.Context) (contractconnection.AllHistoryList, error)
	Events(context.Context, func(contractconnection.Event) error) error
}
type ResolverConfigController interface {
	Hosts(context.Context) (contractresolver.Hosts, error)
	SaveHosts(context.Context, contractresolver.Hosts) (contractresolver.Hosts, error)
	FakeDNS(context.Context) (contractresolver.FakeDNS, error)
	SaveFakeDNS(context.Context, contractresolver.FakeDNS) (contractresolver.FakeDNS, error)
	Server(context.Context) (contractresolver.Server, error)
	SaveServer(context.Context, contractresolver.Server) (contractresolver.Server, error)
	contractresolver.HostEntries
	contractresolver.ResponseRulesController
}
type ResolverController interface {
	Test(context.Context, contractresolver.TestRequest) (contractresolver.TestResponse, error)
	Save(context.Context, contractresolver.Resolver) (contractresolver.Resolver, error)
	Remove(context.Context, string) error
}
type ResolverCacheController interface {
	Cache(context.Context) (contractresolver.DNSCacheList, error)
	ClearCache(context.Context, string, string) (contractresolver.DNSCacheClearResponse, error)
}
type NodeController interface {
	Selected(context.Context) (contractnode.Selection, error)
	Select(context.Context, contractnode.SelectionRequest) error
	Active(context.Context) ([]contractnode.Node, error)
	ExtraInfo(context.Context, string) (contractnode.NodeExtraInfo, error)
	Save(context.Context, contractnode.Node) (contractnode.Node, error)
	Remove(context.Context, string) error
	Use(context.Context, string) error
	CloseNode(context.Context, string) error
	Latency(context.Context, string, contractnode.LatencyRequest) (contractnode.LatencyResponse, error)
	Speed(context.Context, string, contractnode.SpeedTestRequest) (contractnode.ThroughputMeasurement, error)
	Statuses(context.Context, []string) ([]contractnode.RuntimeStatus, error)
	PeerTunnelPeers(context.Context, int) (contractnode.PeerTunnelPeers, error)
	Monitoring(context.Context) (contractnode.MonitoringStatus, error)
	SaveMonitoring(context.Context, contractnode.MonitoringConfig) (contractnode.MonitoringStatus, error)
	SetMonitoringNetworkState(context.Context, contractnode.MonitoringNetworkState) (contractnode.MonitoringStatus, error)
}
type SubscriptionController interface {
	Update(context.Context, []string) error
}
type RouteRuntimeController interface {
	ScheduleApply()
	Apply(context.Context) error
	ActivationStatus(context.Context) (contractroute.RuleActivationStatus, error)
	Test(context.Context, string) (contractroute.RuleTestResponse, error)
	BlockHistory(context.Context) (contractroute.BlockHistoryList, error)
}
type ListRuntimeController interface {
	GeoIPCountries(context.Context) (contractroute.GeoIPCountries, error)
	Refresh(context.Context) error
	ApplyChanges(context.Context) error
	Apply(context.Context) error
	ActivationStatus(context.Context) (contractroute.ListActivationStatus, error)
}
type RegistryCatalogController interface {
	Catalogs(context.Context, bool) (contractroute.RegistryCatalogList, error)
}
type InboundStore interface {
	List(context.Context) ([]contractinbound.Inbound, error)
	Get(context.Context, string) (contractinbound.Inbound, error)
	Save(context.Context, contractinbound.Inbound, int64) error
	Delete(context.Context, string) error
	Settings(context.Context) (store.InboundSettings, error)
	SaveSettings(context.Context, store.InboundSettings) error
}
type SelectorController interface {
	List(context.Context) ([]contractnode.Selector, error)
	Save(context.Context, contractnode.Selector) (contractnode.Selector, error)
	Delete(context.Context, string) error
	References(context.Context, string) ([]contractroute.Reference, error)
	Status(context.Context, string) (contractnode.SelectorRuntimeStatus, error)
}
type Services struct {
	Certificates CertificateController
	Gateway      GatewayController
	Settings     SettingsController
	Inbounds     InboundStore
	// InboundRuntime, LANLink and TrafficControl come from the listener owner.
	InboundRuntime   InboundRuntimeController
	LANLink          LANLinkController
	TrafficControl   TrafficControlController
	Nodes            *store.NodeStore
	Node             NodeController
	Subscriptions    *store.SubscriptionStore
	Resolvers        *store.ResolverStore
	Resolver         ResolverController
	FakeIP           contractresolver.FakeIPEntries
	DNSHistory       DNSHistoryController
	ResolverCache    ResolverCacheController
	ResolverConfig   ResolverConfigController
	Connections      ConnectionMonitor
	Tools            ToolsController
	Diagnostics      DiagnosticsController
	Update           UpdateController
	Frontend         FrontendController
	Backup           BackupController
	Lists            ListRuntimeController
	RouteSettings    *store.RouteSettingsStore
	RouteLists       *store.RouteListStore
	RouteRegistries  *store.RouteRegistryStore
	RegistryCatalogs RegistryCatalogController
	Rules            RouteRuntimeController
	RouteRules       *store.RouteRuleStore
	RouteEditor      *store.RouteEditorStore
	Selectors        SelectorController
	Subscribe        SubscriptionController
	SystemNetwork    SystemNetworkController
	// NetworkProtection is the kill switch; nil where it is unavailable.
	NetworkProtection NetworkProtectionController
	Profiler          ProfilerController
}
type pageInfo struct {
	Page     int `json:"page"`
	PageSize int `json:"pageSize"`
	Total    int `json:"total"`
}
type listResponse[T any] struct {
	Items []T      `json:"items"`
	Page  pageInfo `json:"page"`
}
type inboundConfig struct {
	HijackDNS       bool `json:"hijackDns"`
	HijackDNSFakeIP bool `json:"hijackDnsFakeIp"`
	Sniff           bool `json:"sniff"`
}

func Register(register RegisterFunc, services Services) {
	RegisterOperations(register, NewOperations(services))
}
func defaultInboundConfig() inboundConfig {
	return inboundConfig{HijackDNS: true, HijackDNSFakeIP: true, Sniff: true}
}
func inboundConfigFromStore(config store.InboundSettings) inboundConfig {
	return inboundConfig{HijackDNS: config.HijackDNS, HijackDNSFakeIP: config.HijackDNSFakeIP, Sniff: config.Sniff}
}
func inboundConfigToStore(config inboundConfig) store.InboundSettings {
	return store.InboundSettings{HijackDNS: config.HijackDNS, HijackDNSFakeIP: config.HijackDNSFakeIP, Sniff: config.Sniff}
}
func filterInbounds(items []contractinbound.Inbound, query string) []contractinbound.Inbound {
	query = strings.ToLower(query)
	out := make([]contractinbound.Inbound, 0, len(items))
	for _, item := range items {
		if strings.Contains(strings.ToLower(item.ID), query) || strings.Contains(strings.ToLower(item.Name), query) || strings.Contains(strings.ToLower(item.Network.Type), query) || strings.Contains(strings.ToLower(item.Protocol.Type), query) {
			out = append(out, item)
		}
	}
	return out
}
func filterResolvers(items []contractresolver.Resolver, query string) []contractresolver.Resolver {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return items
	}
	out := make([]contractresolver.Resolver, 0, len(items))
	for _, item := range items {
		if strings.Contains(strings.ToLower(item.ID), query) || strings.Contains(strings.ToLower(item.Name), query) || strings.Contains(strings.ToLower(item.Type), query) || strings.Contains(strings.ToLower(item.Host), query) || strings.Contains(strings.ToLower(item.Subnet), query) || strings.Contains(strings.ToLower(item.TLSServerName), query) {
			out = append(out, item)
		}
	}
	return out
}
func paginate[T any](items []T, page, pageSize int) []T {
	if pageSize <= 0 {
		return items
	}
	if page <= 0 {
		page = 1
	}
	start := (page - 1) * pageSize
	if start >= len(items) {
		return []T{}
	}
	end := min(start+pageSize, len(items))
	return items[start:end]
}
