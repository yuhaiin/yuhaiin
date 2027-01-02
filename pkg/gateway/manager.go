package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
	"github.com/Asutorufa/yuhaiin/pkg/store"
	"github.com/Asutorufa/yuhaiin/pkg/utils/clone"
)

type ConfigStore interface {
	Load(context.Context) (contract.Config, error)
	Save(context.Context, contract.Config) (contract.Config, error)
}

type gatewayRuntime struct {
	engine  *Engine
	tls     *tls.Config
	sources []netip.Prefix
}
type snapshot struct {
	config                contract.Config
	startupError          string
	gateways              map[string]*gatewayRuntime
	rejectDisabled        map[string]struct{}
	listeners             map[string]*gatewayRuntime
	interceptionByGateway map[string]*interceptRule
}

func (s *snapshot) close() {
	for _, g := range s.gateways {
		_ = g.engine.Close()
	}
}

// Manager serializes management changes, stages all listeners/policies, commits
// SQLite, then publishes one immutable snapshot. No fallible work follows commit.
type Manager struct {
	access              netapi.TrafficAccess
	mu                  sync.Mutex
	store               ConfigStore
	statisticsStore     StatisticsStore
	restoredStatistics  map[string]contract.StatisticsTotals
	persistedStatistics map[string]contract.StatisticsTotals
	statisticsStop      chan struct{}
	statisticsDone      chan struct{}
	selectOutbound      SelectOutbound
	current             atomic.Pointer[snapshot]
	listeners           map[string]*listenerRuntime
	Authority           *Authority
	closed              bool
	recoverDestination  func(context.Context, netapi.Address) netapi.Address
	lookupProcess       func(context.Context, netapi.Address)
	localAudit          func(*netapi.Context, string, bool)
	managedCertificates func(context.Context, []string) (*tls.Config, error)
	serveACMEHTTP01     func(string, http.ResponseWriter, *http.Request) bool
	internalConnections sync.Map
	sessionsMu          sync.Mutex
	sessions            map[net.Conn]*singleListener
	interceptServer     *http.Server
	sessionsClosed      bool
}

type Option func(*Manager)

func WithTrafficAccess(access netapi.TrafficAccess) Option {
	return func(m *Manager) { m.access = access }
}

func WithDestinationRecovery(f func(context.Context, netapi.Address) netapi.Address) Option {
	return func(m *Manager) { m.recoverDestination = f }
}
func WithProcessLookup(f func(context.Context, netapi.Address)) Option {
	return func(m *Manager) { m.lookupProcess = f }
}

func WithLocalAudit(f func(*netapi.Context, string, bool)) Option {
	return func(m *Manager) { m.localAudit = f }
}

func NewManager(ctx context.Context, configs ConfigStore, authority *Authority, selectOutbound SelectOutbound, options ...Option) (*Manager, error) {
	m := &Manager{store: configs, Authority: authority, selectOutbound: selectOutbound, listeners: make(map[string]*listenerRuntime), sessions: make(map[net.Conn]*singleListener)}
	m.interceptServer = m.newInterceptServer()
	for _, option := range options {
		option(m)
	}
	config, err := configs.Load(ctx)
	if err != nil {
		return nil, err
	}
	if statisticsStore, ok := configs.(StatisticsStore); ok {
		m.statisticsStore = statisticsStore
		m.restoredStatistics, err = statisticsStore.LoadStatistics(ctx)
		if err != nil {
			return nil, fmt.Errorf("load gateway statistics: %w", err)
		}
		m.persistedStatistics = m.restoredStatistics
	}
	if err := m.start(ctx, config); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Keep the saved draft available for repair without starting a partial
		// policy or preventing unrelated inbound listeners from starting.
		m.current.Store(&snapshot{config: config, startupError: err.Error()})
		log.Warn("gateway startup failed; saved configuration requires repair", "err", err)
	} else {
		m.restoredStatistics = nil
	}
	if m.statisticsStore != nil {
		m.statisticsStop = make(chan struct{})
		m.statisticsDone = make(chan struct{})
		go m.runStatistics()
	}
	return m, nil
}

func (m *Manager) start(ctx context.Context, config contract.Config) error {
	prepared, err := m.prepare(ctx, config)
	if err != nil {
		return err
	}
	listeners, err := m.stageListeners(prepared)
	if err != nil {
		prepared.close()
		return err
	}
	if references, ok := m.store.(interface {
		SynchronizeCertificateReferences(context.Context, contract.Config) error
	}); ok {
		if err := references.SynchronizeCertificateReferences(ctx, prepared.config); err != nil {
			for _, listener := range listeners {
				listener.close()
			}
			prepared.close()
			return err
		}
	}
	m.current.Store(prepared)
	m.publishListeners(listeners, prepared)
	return nil
}

func (m *Manager) Config() contract.Config {
	// Never return aliases into a snapshot to an API decoder or editor.
	return clone.Deep(m.current.Load().config)
}

// Save replaces the configuration. Secret references in config must come from
// Config.
func (m *Manager) Save(ctx context.Context, config contract.Config) (contract.Config, error) {
	return m.save(ctx, func(current contract.Config) (contract.Config, error) { return secret.Merge(ctx, config, current) })
}

// save resolves the next configuration under the lock that serializes every
// writer, so the secrets it keeps are the ones it replaces.
func (m *Manager) save(ctx context.Context, edit func(current contract.Config) (contract.Config, error)) (contract.Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return contract.Config{}, net.ErrClosed
	}
	current := m.current.Load().config
	config, err := edit(m.Config())
	if err != nil {
		return config, err
	}
	if config.Revision != current.Revision {
		return config, store.ErrConflict
	}
	if err = config.Validate(); err != nil {
		return config, err
	}
	if err = authorizeUpstreamDestinations(ctx, current, config); err != nil {
		return config, err
	}
	// Old clients do not know the import safety marker. Preserve it on disabled
	// Gateways until an administrator explicitly enables the repaired Gateway.
	config.Gateways = contract.PreserveDisabledGuards(current.Gateways, config.Gateways)
	prepared, err := m.prepare(ctx, config)
	if err != nil {
		return config, err
	}
	listeners, err := m.stageListeners(prepared)
	if err != nil {
		prepared.close()
		return config, err
	}
	saved, err := m.store.Save(ctx, prepared.config)
	if err != nil {
		for _, l := range listeners {
			l.close()
		}
		prepared.close()
		return config, err
	}
	prepared.config = saved
	for id := range m.persistedStatistics {
		if prepared.gateways[id] == nil {
			delete(m.persistedStatistics, id)
		}
	}
	m.restoredStatistics = nil
	old := m.current.Swap(prepared)
	m.publishListeners(listeners, prepared)
	old.close()
	return m.Config(), nil
}

func (m *Manager) prepare(ctx context.Context, config contract.Config) (*snapshot, error) {
	// The snapshot owns its configuration, so that callers can go on editing.
	config = clone.Deep(config).Normalize()
	s := &snapshot{config: config, gateways: make(map[string]*gatewayRuntime), listeners: make(map[string]*gatewayRuntime), interceptionByGateway: make(map[string]*interceptRule)}
	success := false
	defer func() {
		if !success {
			s.close()
		}
	}()
	for _, g := range config.Gateways {
		if g.ID == "" || g.Name == "" || s.gateways[g.ID] != nil || g.MaxBodyBytes < 0 {
			return nil, errors.New("gateway requires unique ID, name and valid body limit")
		}
		if !g.Enabled && g.RejectWhenDisabled {
			if s.rejectDisabled == nil {
				s.rejectDisabled = make(map[string]struct{})
			}
			s.rejectDisabled[g.ID] = struct{}{}
		}
		engine, err := NewEngine(g, m.selectForRequest)
		if err != nil {
			return nil, fmt.Errorf("gateway %s: %w", g.ID, err)
		}
		entry := &gatewayRuntime{engine: engine}
		s.gateways[g.ID] = entry
		engine.localAudit = m.localAudit
		engine.access = m.access
		restored, shouldRestore := m.restoredStatistics[g.ID]
		if previous := m.current.Load(); previous != nil {
			if old := previous.gateways[g.ID]; old != nil {
				engine.Counters = old.engine.Counters
				shouldRestore = false
			}
		}
		if shouldRestore {
			engine.Counters.restoreStatistics(restored)
		}
		if engine.filters, err = CompileFilters(g.Filters); err != nil {
			return nil, err
		}
		if g.Listener != nil {
			if err := m.prepareListener(ctx, *g.Listener, entry); err != nil {
				return nil, err
			}
			if _, exists := s.listeners[g.Listener.Listen]; exists {
				return nil, errors.New("duplicate gateway listen address")
			}
			// Reserve disabled addresses too to reject ambiguous configurations.
			s.listeners[g.Listener.Listen] = entry
		}
		if g.Interception != nil {
			rule, err := m.prepareInterception(g.ID, *g.Interception)
			if err != nil {
				return nil, err
			}
			if g.Enabled && (rule.config.Mode == "http_only" || rule.config.Mode == "https_mitm") {
				s.interceptionByGateway[g.ID] = rule
			}
		}
	}
	for address, g := range s.listeners {
		if !g.engine.config.Enabled {
			delete(s.listeners, address)
		}
	}
	success = true
	return s, nil
}

// prepareListener validates a listener and loads its ACL and certificate.
func (m *Manager) prepareListener(ctx context.Context, l contract.Listener, entry *gatewayRuntime) error {
	if !slices.Contains([]string{"", "off", "termination"}, l.TLSMode) {
		return errors.New("listener TLS mode must be off or termination")
	}
	if len(l.ManagedCertificateIDs) > 0 && (l.TLSMode != "termination" || l.CertificateFile != "" || l.KeyFile != "") {
		return errors.New("managed certificates require a TLS termination listener without file certificates")
	}
	host, port, err := net.SplitHostPort(l.Listen)
	if err != nil {
		return err
	}
	if l.ACMEHTTP01 {
		if port != "80" || l.TLSMode == "termination" {
			return errors.New("HTTP-01 requires an explicitly enabled plaintext port-80 listener")
		}
		if m.serveACMEHTTP01 == nil {
			return errors.New("HTTP-01 service is unavailable")
		}
	}
	for _, source := range l.AllowedSources {
		prefix, err := netip.ParsePrefix(source)
		if err != nil {
			return fmt.Errorf("invalid source CIDR %q", source)
		}
		entry.sources = append(entry.sources, prefix)
	}
	ip, err := netip.ParseAddr(host)
	if (err != nil || !ip.IsLoopback()) && len(entry.sources) == 0 {
		return errors.New("non-loopback gateway listener requires allowedSources CIDRs")
	}
	if l.TLSMode != "termination" {
		return nil
	}
	if len(l.ManagedCertificateIDs) > 0 {
		if m.managedCertificates == nil {
			return errors.New("managed certificate service is unavailable")
		}
		if entry.tls, err = m.managedCertificates(ctx, l.ManagedCertificateIDs); err != nil {
			return err
		}
	} else {
		certificate, err := tls.LoadX509KeyPair(l.CertificateFile, l.KeyFile)
		if err != nil {
			return errors.New("load gateway listener certificate failed")
		}
		entry.tls = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}}
	}
	ytls.LogPQFallback(entry.tls)
	return nil
}

func (m *Manager) prepareInterception(gatewayID string, i contract.Interception) (*interceptRule, error) {
	if !slices.Contains([]string{"off", "http_only", "tls_passthrough", "https_mitm"}, i.Mode) {
		return nil, errors.New("unsupported interception mode")
	}
	if i.Mode == "https_mitm" && (m.Authority == nil || !m.Authority.Status().Present) {
		return nil, errors.New("generate a gateway CA before enabling MITM")
	}
	if i.Mode == "https_mitm" && len(i.Domains) == 0 {
		return nil, errors.New("MITM requires an explicit domain allowlist")
	}
	if !slices.Contains([]string{"", "passthrough", "reject"}, i.UnknownTLS) {
		return nil, errors.New("unknown TLS strategy must be passthrough or reject")
	}
	rule := &interceptRule{gatewayID: gatewayID, config: i}
	for _, source := range i.Sources {
		prefix, err := netip.ParsePrefix(source)
		if err != nil {
			return nil, err
		}
		rule.sources = append(rule.sources, prefix)
	}
	for _, domain := range slices.Concat(i.Domains, i.ExcludeDomains) {
		if hostname(strings.TrimPrefix(domain, "*.")) == "" || strings.ContainsAny(strings.TrimPrefix(domain, "*."), "/ *\r\n") {
			return nil, errors.New("invalid interception domain")
		}
	}
	return rule, nil
}

func (m *Manager) Test(request contract.TestRequest) (contract.TestResult, error) {
	s := m.current.Load()
	g := s.gateways[request.GatewayID]
	if g == nil {
		return contract.TestResult{}, errors.New("gateway not found")
	}
	result, err := g.engine.Test(request)
	var source netip.Addr
	if request.SourceIP != "" {
		var parseErr error
		source, parseErr = netip.ParseAddr(request.SourceIP)
		if parseErr != nil {
			return result, errors.New("invalid test source IP")
		}
		source = source.Unmap()
	}
	// Report interception for the selected Gateway; the preceding L4 decision
	// is outside this tester. Direct listeners use their own site certificates.
	result.RequiresMITM = false
	if err == nil {
		parsed, _ := url.Parse(request.URL)
		if parsed.Scheme == "https" {
			port := uint16(443)
			if parsed.Port() != "" {
				value, parseErr := strconv.ParseUint(parsed.Port(), 10, 16)
				if parseErr != nil {
					return result, errors.New("invalid test URL port")
				}
				port = uint16(value)
			}
			result.RequiresMITM = sessionAllowed(s, interceptSession{gatewayID: request.GatewayID, mitm: true, host: hostname(parsed.Hostname()), port: port, process: request.Process, source: source})
		}
	}
	return result, err
}

func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	if m.statisticsStop != nil {
		close(m.statisticsStop)
	}
	m.sessionsMu.Lock()
	m.sessionsClosed = true
	for conn := range m.sessions {
		_ = conn.Close()
	}
	m.sessionsMu.Unlock()
	for addr, l := range m.listeners {
		l.close()
		delete(m.listeners, addr)
	}
	if s := m.current.Load(); s != nil {
		s.close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := m.flushStatisticsLocked(ctx)
	m.mu.Unlock()
	if m.statisticsDone != nil {
		<-m.statisticsDone
	}
	return err
}
