package netapi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"

	contractconnection "github.com/Asutorufa/yuhaiin/pkg/contract/connection"
)

type PacketSniffer interface {
	Packet(*Context, []byte)
}

type ResolverMode int

const (
	ResolverModeNoSpecified ResolverMode = iota
	ResolverModePreferIPv6
	ResolverModePreferIPv4
)

type ResolverOptions struct {
	resolver                Resolver
	mode                    ResolverMode
	isResolver              bool
	udpSkipResolveTarget    bool
	useFakeIP               bool
	fakeIPSkipCheckUpstream bool
}

// RouteIPError reports why IP-dependent routing could not resolve its target.
func (c *ConnOptions) RouteIPError() error {
	if c.routeCache != nil {
		return c.routeCache.err
	}
	return nil
}

func (r *ResolverOptions) SetResolver(resolver Resolver) *ResolverOptions {
	if r.isResolver && r.resolver != nil {
		return r
	}

	r.resolver = resolver
	return r
}

func (r *ResolverOptions) Resolver() Resolver {
	if r.resolver != nil {
		return r.resolver
	}

	return nil
}

func (r *ResolverOptions) IsResolver() bool {
	return r.isResolver
}

func (r *ResolverOptions) SetIsResolver() *ResolverOptions {
	r.isResolver = true
	return r
}

func (r *ResolverOptions) SetMode(mode ResolverMode) *ResolverOptions {
	r.mode = mode
	return r
}

func (r *ResolverOptions) Mode() ResolverMode {
	return r.mode
}

func (r *ResolverOptions) SetUdpSkipResolveTarget(skip bool) *ResolverOptions {
	r.udpSkipResolveTarget = skip
	return r
}

func (r ResolverOptions) UdpSkipResolveTarget() bool {
	return r.udpSkipResolveTarget
}

func (s *ResolverOptions) SetUseFakeIP(force bool) *ResolverOptions {
	s.useFakeIP = force
	return s
}

func (s *ResolverOptions) UseFakeIP() bool {
	return s.useFakeIP
}

func (s *ResolverOptions) SetFakeIPSkipCheckUpstream(skip bool) *ResolverOptions {
	s.fakeIPSkipCheckUpstream = skip
	return s
}

func (s *ResolverOptions) FakeIPSkipCheckUpstream() bool {
	return s.fakeIPSkipCheckUpstream
}

// Shared by every lookup, so callers must not modify them. Their capacity equals
// their length: appending to one copies it.
var (
	preferIPv4Opts = []func(*LookupIPOption){func(li *LookupIPOption) { li.Mode = ResolverModePreferIPv4 }}
	preferIPv6Opts = []func(*LookupIPOption){func(li *LookupIPOption) { li.Mode = ResolverModePreferIPv6 }}
)

func (r ResolverOptions) Opts(reverse bool) []func(*LookupIPOption) {
	switch {
	case r.mode == ResolverModePreferIPv4, r.mode == ResolverModePreferIPv6 && reverse:
		return preferIPv4Opts
	case r.mode == ResolverModePreferIPv6:
		return preferIPv6Opts
	}

	return nil
}

type routeCache struct {
	ips *IPs
	err error
}

type dnsRoute struct {
	domain   string
	decision any
}

type ConnOptions struct {
	bindAddress    string
	bindInterface  string
	resolver       ResolverOptions
	maxminddbGeoip MaxMindDB
	// Few flows set routeCache or dnsRoute, so they do not take space in all.
	routeCache *routeCache
	// dnsRoute carries a resolver route decision from the cache-only probe to
	// the queued upstream query of the same request, so route matching runs once.
	dnsRoute  *dnsRoute
	lists     []string
	listNames map[string]string

	routeMode      string
	unmappedFakeIP bool
	skipRoute      bool
	isUdp          bool
}

func (s *ConnOptions) SetBindAddress(str string) *ConnOptions {
	if str == "" {
		return s
	}

	s.bindAddress = str
	return s
}

func (s *ConnOptions) BindAddress() string {
	return s.bindAddress
}

func (s *ConnOptions) SetBindInterface(str string) *ConnOptions {
	if str == "" {
		return s
	}

	s.bindInterface = str
	return s
}

func (s *ConnOptions) BindInterface() string {
	return s.bindInterface
}

func (s *ConnOptions) Resolver() *ResolverOptions {
	return &s.resolver
}

func (s *ConnOptions) SetResolver(resolver ResolverOptions) *ConnOptions {
	s.resolver = resolver
	return s
}

func (s *ConnOptions) SetRouteMode(mode string) *ConnOptions {
	// skip if already set. A gateway is not final: a flow it declines, and every
	// request it sends, is routed again.
	if s.routeMode != "" && s.routeMode != "bypass" && s.routeMode != "gateway" {
		return s
	}

	s.routeMode = mode
	return s
}

// MarkUnmappedFakeIP is an unconditional safety boundary; route overrides
// cannot turn a missing synthetic-IP mapping into a real outbound dial.
func (s *ConnOptions) MarkUnmappedFakeIP()  { s.unmappedFakeIP = true }
func (s *ConnOptions) UnmappedFakeIP() bool { return s.unmappedFakeIP }

func (s *ConnOptions) RouteMode() string {
	if s.routeMode == "" {
		return "bypass"
	}
	return s.routeMode
}

func (s *ConnOptions) SetSkipRoute(skip bool) *ConnOptions {
	s.skipRoute = skip
	return s
}

func (s *ConnOptions) SkipRoute() bool {
	return s.skipRoute
}

func (s *ConnOptions) SetIsUdp(isUdp bool) *ConnOptions {
	s.isUdp = isUdp
	return s
}

func (s *ConnOptions) IsUdp() bool {
	return s.isUdp
}

func (s *ConnOptions) setRouteCache(ips *IPs, err error) *ConnOptions {
	s.routeCache = &routeCache{ips, err}
	return s
}

// SetDNSRouteDecision records the route decision for domain made by a cache-only
// probe. It is consumed at most once by TakeDNSRouteDecision.
func (s *ConnOptions) SetDNSRouteDecision(domain string, decision any) {
	s.dnsRoute = &dnsRoute{domain, decision}
}

// TakeDNSRouteDecision returns and clears a decision recorded for domain.
func (s *ConnOptions) TakeDNSRouteDecision(domain string) (any, bool) {
	r := s.dnsRoute
	if r == nil || r.domain != domain {
		return nil, false
	}
	s.dnsRoute = nil
	return r.decision, true
}

// RouteIPsKnown reports that RouteIPs will not look anything up.
func (s *ConnOptions) RouteIPsKnown() bool { return s.routeCache != nil }

func (s *ConnOptions) RouteIPs(ctx context.Context, addr Address) (*IPs, error) {
	if rc := s.routeCache; rc != nil {
		return rc.ips, rc.err
	}

	matchResolver := s.Resolver().Resolver()
	if matchResolver == nil {
		return nil, errors.New("not found resolver")
	}

	var ips *IPs
	var err error
	if DNSCacheOnly(ctx) {
		ips, err = CachedLookupIP(ctx, matchResolver, addr.Hostname())
	} else {
		ips, err = matchResolver.LookupIP(ctx, addr.Hostname())
	}
	s.setRouteCache(ips, err)
	if err != nil {
		return nil, errors.New("not found ips")
	}

	return ips, nil
}

func (s *ConnOptions) AddLists(lists ...string) *ConnOptions {
	for _, list := range lists {
		if list == "" {
			continue
		}
		if s.HasList(list) {
			continue
		}

		s.lists = append(s.lists, list)
	}

	return s
}

func (s *ConnOptions) Lists() []string {
	return s.lists
}

// SetMatchedLists binds matching identities and labels to the same runtime snapshot.
// The supplied names are immutable and can be shared by connections.
func (s *ConnOptions) SetMatchedLists(ids []string, names map[string]string) {
	s.lists = ids
	s.listNames = names
}

func (s *ConnOptions) ListName(id string) string {
	if name := s.listNames[id]; name != "" {
		return name
	}
	return id
}

func (s *ConnOptions) MatchedListNames() map[string]string {
	names := make(map[string]string, len(s.lists))
	for _, id := range s.lists {
		names[id] = s.ListName(id)
	}
	return names
}

func (s *ConnOptions) HasList(list string) bool {
	return slices.Contains(s.lists, list)
}

type MaxMindDB interface {
	Lookup(ip netip.Addr) (string, error)
	LookupAddr(ctx context.Context, addr Address) (string, error)
}

func (s *ConnOptions) SetMaxminddb(maxminddbGeoip MaxMindDB) *ConnOptions {
	s.maxminddbGeoip = maxminddbGeoip
	return s
}

func (s *ConnOptions) Maxminddb() MaxMindDB {
	return s.maxminddbGeoip
}

type Sniff struct {
	protocol      string `metrics:"Protocol"`
	process       string `metrics:"Process"`
	tlsServerName string `metrics:"TLS Servername"`
	httpHost      string `metrics:"HTTP Host"`
	processPid    uint   `metrics:"Pid"`
	processUid    uint   `metrics:"Uid"`
}

type AddrInfo struct {
	domainString string `metrics:"DOMAIN"`
	ipString     string `metrics:"IP"`
	geo          string `metrics:"Geo"`
	selectorID   string `metrics:"SelectorID"`
	selectorName string `metrics:"SelectorName"`
	ruleID       string `metrics:"RuleID"`
	ruleName     string `metrics:"RuleName"`
	// dns resolver
	component    string `metrics:"Component"`
	udpMigrateID uint64 `metrics:"UDP MigrateID"`
}

type Context struct {
	context.Context

	Source        net.Addr `metrics:"Source"`
	Destination   net.Addr `metrics:"Destination"`
	authorization *TrafficAuthorization

	inbound       net.Addr               `metrics:"Inbound"`
	inboundName   string                 `metrics:"InboundName"`
	inboundID     string                 `metrics:"InboundID"`
	interfaceName atomic.Pointer[string] `metrics:"InterfaceName"`
	fakeIP        net.Addr               `metrics:"FakeIP"`
	hosts         net.Addr               `metrics:"Hosts"`

	addrInfo *AddrInfo

	sniff *Sniff `metrics:"Sniff"`

	ruleChain     []contractconnection.MatchHistoryEntry `metrics:"Rule Chain"`
	sharedHistory bool

	connOptions *ConnOptions

	// processScope looks up sockets in the isolated network namespace that
	// produced this flow. When set, the host namespace is never consulted.
	processScope ProcessDumper

	Hash     string `metrics:"Hash"`
	NodeName string `metrics:"NodeName"`
}

func (c *Context) NewMatch(ruleName string) {
	c.NewRuleMatch("", ruleName)
}

// ForkContext isolates dial attempts while retaining routing and inbound metadata.
// Strings and list labels are immutable; mutable option containers are copied.
func ForkContext(ctx context.Context) *Context {
	parent := GetContext(ctx)
	child := &Context{Context: ctx, Source: parent.Source, Destination: parent.Destination,
		inbound: parent.inbound, inboundName: parent.inboundName, inboundID: parent.inboundID,
		fakeIP: parent.fakeIP, hosts: parent.hosts, Hash: parent.Hash, NodeName: parent.NodeName,
		ruleChain: parent.ruleChain, sharedHistory: true, processScope: parent.processScope}
	child.interfaceName.Store(parent.interfaceName.Load())
	if parent.addrInfo != nil {
		child.addrInfo = new(*parent.addrInfo)
	}
	if parent.sniff != nil {
		child.sniff = new(*parent.sniff)
	}
	if parent.connOptions != nil {
		child.connOptions = new(*parent.connOptions)
		child.connOptions.lists = slices.Clone(parent.connOptions.lists)
	}
	return child
}

// AcceptDialResult publishes only the winning outbound identity and bindings.
func (c *Context) AcceptDialResult(child *Context) {
	c.Hash, c.NodeName = child.Hash, child.NodeName
	c.interfaceName.Store(child.interfaceName.Load())
	if c.connOptions == nil && child.connOptions == nil {
		return
	}
	options := c.ConnOptions()
	options.bindAddress, options.bindInterface = child.bindings()
}

func (c *Context) bindings() (address, iface string) {
	if c.connOptions == nil {
		return "", ""
	}
	return c.connOptions.bindAddress, c.connOptions.bindInterface
}

// NewRuleMatch starts the history of a rule. Rules record a few results each, so
// they share chunks: the new entry takes over the unused tail of the previous one.
func (c *Context) NewRuleMatch(id, name string) {
	c.unshareHistory(1)
	entry := contractconnection.MatchHistoryEntry{RuleID: id, RuleName: name}
	if n := len(c.ruleChain); n > 0 {
		last := &c.ruleChain[n-1]
		entry.History = last.History[len(last.History):]
		clipHistory(last)
	}
	c.ruleChain = append(c.ruleChain, entry)
}

// clipHistory gives up the unused tail of the entry.
func clipHistory(entry *contractconnection.MatchHistoryEntry) {
	if len(entry.History) == 0 {
		entry.History = nil
		return
	}
	entry.History = slices.Clip(entry.History)
}

// unshareHistory makes the chain writable, with room for n more entries if it
// has to be copied. The tail of the last entry stays with the other owner.
func (c *Context) unshareHistory(n int) {
	if !c.sharedHistory {
		return
	}
	c.ruleChain = append(make([]contractconnection.MatchHistoryEntry, 0, len(c.ruleChain)+n), c.ruleChain...)
	c.sharedHistory = false
	if len(c.ruleChain) > 0 {
		clipHistory(&c.ruleChain[len(c.ruleChain)-1])
	}
}

// ResetRuleMatches drops the matches of an earlier evaluation. The entries can
// be shared with a fork or a reader, so they are not reused.
func (c *Context) ResetRuleMatches() { c.ruleChain, c.sharedHistory = nil, false }

// ReserveRuleMatches sizes the rule chain for up to n more entries with one
// allocation, instead of regrowing it once per evaluated rule.
func (c *Context) ReserveRuleMatches(n int) {
	if n <= 0 {
		return
	}
	c.unshareHistory(n)
	if free := cap(c.ruleChain) - len(c.ruleChain); free < n {
		chain := make([]contractconnection.MatchHistoryEntry, len(c.ruleChain), len(c.ruleChain)+n)
		copy(chain, c.ruleChain)
		c.ruleChain = chain
	}
}

// CompactRuleMatches drops reserved capacity that matching did not use. The
// chain lives as long as the connection, so a mostly empty tail is copied away.
func (c *Context) CompactRuleMatches() {
	if c.sharedHistory {
		return
	}
	if len(c.ruleChain) == 0 {
		c.ruleChain = nil
		return
	}
	clipHistory(&c.ruleChain[len(c.ruleChain)-1])
	if cap(c.ruleChain) > 2*len(c.ruleChain) {
		c.ruleChain = slices.Clone(c.ruleChain)
	}
}

func (c *Context) AddMatchHistory(listName string, matched bool) {
	c.AddConditionHistory("", "", listName, matched)
}

func (c *Context) RecordingMatchHistory() bool { return len(c.ruleChain) > 0 }

func (c *Context) AddConditionHistory(kind, id, name string, matched bool) {
	if len(c.ruleChain) == 0 {
		return
	}
	c.unshareHistory(0)
	last := &c.ruleChain[len(c.ruleChain)-1]
	if n := len(last.History); n == cap(last.History) {
		// Chunks grow with the number of rules, so a long chain takes few of
		// them and an early match wastes little.
		history := make([]contractconnection.MatchResult, n, max(1, 2*n, min(len(c.ruleChain), 32)))
		copy(history, last.History)
		last.History = history
	}
	last.History = append(last.History, contractconnection.MatchResult{Kind: kind, ID: id, ListName: name, Matched: matched})
}

func (c *Context) SetRuleMatchTemplate(template *contractconnection.MatchTraceTemplate) {
	if len(c.ruleChain) == 0 {
		return
	}
	c.unshareHistory(0)
	c.ruleChain[len(c.ruleChain)-1].TraceTemplate = template
}

func (c *Context) MatchHistory() []contractconnection.MatchHistoryEntry { return c.ruleChain }

func (c *Context) setAddrInfo(f func(*AddrInfo)) {
	if c.addrInfo == nil {
		c.addrInfo = &AddrInfo{}
	}

	f(c.addrInfo)
}

func (s *Context) SetDomainString(str string) *Context {
	if str == "" {
		return s
	}

	s.setAddrInfo(func(a *AddrInfo) {
		a.domainString = str
	})

	return s
}

func (s *Context) GetDomainString() string {
	if s.addrInfo != nil {
		return s.addrInfo.domainString
	}
	return ""
}

func (s *Context) SetIPString(str string) *Context {
	if str == "" {
		return s
	}

	s.setAddrInfo(func(a *AddrInfo) {
		a.ipString = str
	})

	return s
}

func (s *Context) GetIPString() string {
	if s.addrInfo != nil {
		return s.addrInfo.ipString
	}
	return ""
}

func (s *Context) ConnOptions() *ConnOptions {
	if s.connOptions == nil {
		s.connOptions = &ConnOptions{}
	}

	return s.connOptions
}

func (s *Context) SetSelector(id, name string) *Context {
	if s.addrInfo == nil && id == "" && name == "" {
		return s
	}
	s.setAddrInfo(func(a *AddrInfo) { a.selectorID, a.selectorName = id, name })
	return s
}

func (s *Context) Selector() (id, name string) {
	if s.addrInfo == nil {
		return
	}
	return s.addrInfo.selectorID, s.addrInfo.selectorName
}

func (s *Context) SetMatchedRule(id, name string) *Context {
	if s.addrInfo == nil && id == "" && name == "" {
		return s
	}
	s.setAddrInfo(func(a *AddrInfo) { a.ruleID, a.ruleName = id, name })
	return s
}

func (s *Context) MatchedRule() (id, name string) {
	if s.addrInfo == nil {
		return
	}
	return s.addrInfo.ruleID, s.addrInfo.ruleName
}

func (s *Context) SetComponent(str string) *Context {
	if str == "" {
		return s
	}

	s.setAddrInfo(func(a *AddrInfo) {
		a.component = str
	})

	return s
}

func (s *Context) GetComponent() string {
	if s.addrInfo != nil {
		return s.addrInfo.component
	}
	return ""
}

func (s *Context) SetUDPMigrateID(id uint64) *Context {
	if id == 0 {
		return s
	}

	s.setAddrInfo(func(a *AddrInfo) {
		a.udpMigrateID = id
	})

	return s
}

func (s *Context) GetUDPMigrateID() uint64 {
	if s.addrInfo != nil {
		return s.addrInfo.udpMigrateID
	}
	return 0
}

func (c *Context) GetGeo() string {
	if c.addrInfo != nil {
		return c.addrInfo.geo
	}
	return ""
}

func (c *Context) SetGeo(str string) *Context {
	if c.addrInfo == nil && str == "" {
		return c
	}

	c.setAddrInfo(func(a *AddrInfo) {
		a.geo = str
	})
	return c
}

func (c *Context) SetInbound(addr net.Addr) *Context {
	if addr == nil {
		return c
	}

	c.inbound = addr

	return c
}

func (c *Context) GetInbound() net.Addr {
	return c.inbound
}

func (c *Context) SetInboundName(name string) *Context {
	if name == "" {
		return c
	}

	c.inboundName = name

	return c
}

func (c *Context) SetInboundID(id string) *Context { c.inboundID = id; return c }
func (c *Context) GetInboundID() string {
	return c.inboundID
}

func (c *Context) SetInterface(name string) *Context {
	if name == "" {
		return c
	}

	c.interfaceName.Store(&name)

	return c
}

func (c *Context) GetInterface() string {
	name := c.interfaceName.Load()

	if name != nil {
		return *name
	}
	return ""
}

func (c *Context) GetInboundName() string {
	return c.inboundName
}

func (c *Context) SetFakeIP(addr net.Addr) *Context {
	if addr == nil {
		return c
	}

	c.fakeIP = addr

	return c
}

func (c *Context) GetFakeIP() net.Addr {
	return c.fakeIP
}

func (c *Context) SetHosts(addr net.Addr) *Context {
	if addr == nil {
		return c
	}

	c.hosts = addr

	return c
}

func (c *Context) GetHosts() net.Addr {
	return c.hosts
}

func (c *Context) setSniff(f func(*Sniff)) {
	if c.sniff == nil {
		c.sniff = &Sniff{}
	}

	f(c.sniff)
}

func (c *Context) SetProtocol(p string) *Context {
	if p == "" {
		return c
	}
	c.setSniff(func(s *Sniff) {
		s.protocol = p
	})
	return c
}

func (c *Context) GetProtocol() string {
	if c.sniff != nil {
		return c.sniff.protocol
	}
	return ""
}

func (c *Context) SetProcess(p string, pid, uid uint) *Context {
	if p == "" && pid == 0 && uid == 0 {
		return c
	}

	c.setSniff(func(s *Sniff) {
		s.process = p
		s.processPid = pid
		s.processUid = uid
	})
	return c
}

// SetProcessScope binds process lookups to the namespace that owns the
// flow's source socket. A nil scope means the host namespace.
func (c *Context) SetProcessScope(scope ProcessDumper) *Context {
	c.processScope = scope
	return c
}

func (c *Context) ProcessScope() ProcessDumper { return c.processScope }

func (c *Context) GetProcess() (string, uint, uint) {
	if c.sniff != nil {
		return c.sniff.process, c.sniff.processPid, c.sniff.processUid
	}
	return "", 0, 0
}

func (c *Context) GetProcessName() string {
	if c.sniff != nil {
		return c.sniff.process
	}
	return ""
}

func (c *Context) GetProcessPid() uint {
	if c.sniff != nil {
		return c.sniff.processPid
	}
	return 0
}

func (c *Context) GetProcessUid() uint {
	if c.sniff != nil {
		return c.sniff.processUid
	}
	return 0
}

func (c *Context) SetTLSServerName(str string) *Context {
	if str == "" {
		return c
	}

	c.setSniff(func(s *Sniff) {
		s.tlsServerName = str
	})
	return c
}

func (c *Context) GetTLSServerName() string {
	if c.sniff != nil {
		return c.sniff.tlsServerName
	}
	return ""
}

func (c *Context) SetHTTPHost(str string) *Context {
	if str == "" {
		return c
	}

	c.setSniff(func(s *Sniff) {
		s.httpHost = str
	})
	return c
}

func (c *Context) GetHTTPHost() string {
	if c.sniff != nil {
		return c.sniff.httpHost
	}
	return ""
}

func (c *Context) SniffHost() string {
	if c.GetTLSServerName() != "" {
		return c.GetTLSServerName()
	}

	return c.GetHTTPHost()
}

func (c *Context) Value(key any) any {
	switch key {
	case trafficAuthorizationKey{}:
		if c.authorization != nil {
			return c.authorization
		}
		return c.Context.Value(key)
	case contextKey{}:
		return c
	default:
		return c.Context.Value(key)
	}
}

type contextKey struct{}

func WithContext(ctx context.Context) *Context {
	return &Context{
		Context: ctx,
	}
}

func GetContext(ctx context.Context) *Context {
	v, ok := ctx.Value(contextKey{}).(*Context)
	if !ok {
		return &Context{
			Context: ctx,
		}
	}

	return v
}

func GetOrNewContext(ctx context.Context) (context.Context, *Context) {
	v := GetContextOrNil(ctx)
	if v != nil {
		return ctx, v
	}

	c := WithContext(ctx)
	return c, c
}

func GetContextOrNil(ctx context.Context) *Context {
	v, ok := ctx.Value(contextKey{}).(*Context)
	if !ok {
		return nil
	}

	return v
}

func NewDialError(network string, err error, addr net.Addr) *DialError {
	if ne, ok := errors.AsType[*DialError](err); ok {
		return ne
	}

	return &DialError{
		Op:   "dial",
		Net:  network,
		Err:  err,
		Addr: addr,
	}
}

// OpError is the error type usually returned by functions in the net
// package. It describes the operation, network type, and address of
// an error.
type DialError struct {
	// Addr is the network address for which this error occurred.
	// For local operations, like Listen or SetDeadline, Addr is
	// the address of the local endpoint being manipulated.
	// For operations involving a remote network connection, like
	// Dial, Read, or Write, Addr is the remote address of that
	// connection.
	Addr net.Addr

	// Err is the error that occurred during the operation.
	// The Error method panics if the error is nil.
	Err error
	// Op is the operation which caused the error, such as
	// "read" or "write".
	Op string

	// Net is the network type on which this error occurred,
	// such as "tcp" or "udp6".
	Net string

	Sniff string
}

func (e *DialError) Unwrap() error { return e.Err }

func (e *DialError) Error() string {
	if e == nil {
		return "<nil>"
	}
	s := e.Op
	if e.Sniff != "" {
		s += " [sniffed " + e.Sniff + "]"
	}
	if e.Net != "" {
		s += " " + e.Net
	}
	if e.Addr != nil {
		s += " "
		s += e.Addr.String()
	}
	s += ": " + e.Err.Error()
	return s
}
