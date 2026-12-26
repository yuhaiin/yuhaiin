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
		return c.routeCache.Err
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

func (r ResolverOptions) Opts(reverse bool) []func(*LookupIPOption) {
	switch r.mode {
	case ResolverModePreferIPv6, ResolverModePreferIPv4:
		return []func(*LookupIPOption){func(li *LookupIPOption) {
			if r.mode == ResolverModePreferIPv4 || reverse {
				li.Mode = ResolverModePreferIPv4
			} else {
				li.Mode = ResolverModePreferIPv6
			}
		}}
	}

	return nil
}

type ConnOptions struct {
	bindAddress    *string
	bindInterface  *string
	resolver       *ResolverOptions
	maxminddbGeoip MaxMindDB
	routeCache     *struct {
		IPs *IPs
		Err error
	}
	// dnsRoute carries a resolver route decision from the cache-only probe to
	// the queued upstream query of the same request, so route matching runs once.
	dnsRoute *struct {
		domain   string
		decision any
	}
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

	s.bindAddress = &str
	return s
}

func (s *ConnOptions) BindAddress() string {
	if s.bindAddress != nil {
		return *s.bindAddress
	}
	return ""
}

func (s *ConnOptions) SetBindInterface(str string) *ConnOptions {
	if str == "" {
		return s
	}

	s.bindInterface = &str
	return s
}

func (s *ConnOptions) BindInterface() string {
	if s.bindInterface != nil {
		return *s.bindInterface
	}
	return ""
}

func (s *ConnOptions) Resolver() *ResolverOptions {
	if s.resolver == nil {
		s.resolver = &ResolverOptions{}
	}

	return s.resolver
}

func (s *ConnOptions) SetResolver(resolver ResolverOptions) *ConnOptions {
	s.resolver = &resolver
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
	s.routeCache = &struct {
		IPs *IPs
		Err error
	}{ips, err}
	return s
}

// SetDNSRouteDecision records the route decision for domain made by a cache-only
// probe. It is consumed at most once by TakeDNSRouteDecision.
func (s *ConnOptions) SetDNSRouteDecision(domain string, decision any) {
	s.dnsRoute = &struct {
		domain   string
		decision any
	}{domain, decision}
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

func (s *ConnOptions) RouteIPs(ctx context.Context, addr Address) (*IPs, error) {
	if rc := s.routeCache; rc != nil {
		return rc.IPs, rc.Err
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
	protocol      *string `metrics:"Protocol"`
	process       *string `metrics:"Process"`
	tlsServerName *string `metrics:"TLS Servername"`
	httpHost      *string `metrics:"HTTP Host"`
	processPid    uint    `metrics:"Pid"`
	processUid    uint    `metrics:"Uid"`
}

type AddrInfo struct {
	domainString *string `metrics:"DOMAIN"`
	ipString     *string `metrics:"IP"`
	geo          *string `metrics:"Geo"`
	selectorID   *string `metrics:"SelectorID"`
	selectorName *string `metrics:"SelectorName"`
	ruleID       *string `metrics:"RuleID"`
	ruleName     *string `metrics:"RuleName"`
	// dns resolver
	component    *string `metrics:"Component"`
	udpMigrateID uint64  `metrics:"UDP MigrateID"`
}

type Context struct {
	context.Context

	Source        net.Addr `metrics:"Source"`
	Destination   net.Addr `metrics:"Destination"`
	authorization *TrafficAuthorization

	inbound       *net.Addr              `metrics:"Inbound"`
	inboundName   *string                `metrics:"InboundName"`
	inboundID     *string                `metrics:"InboundID"`
	interfaceName atomic.Pointer[string] `metrics:"InterfaceName"`
	fakeIP        *net.Addr              `metrics:"FakeIP"`
	hosts         *net.Addr              `metrics:"Hosts"`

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
		if parent.connOptions.resolver != nil {
			child.connOptions.resolver = new(*parent.connOptions.resolver)
		}
	}
	return child
}

// AcceptDialResult publishes only the winning outbound identity and bindings.
func (c *Context) AcceptDialResult(child *Context) {
	c.Hash, c.NodeName = child.Hash, child.NodeName
	c.interfaceName.Store(child.interfaceName.Load())
	c.ConnOptions().bindAddress = child.ConnOptions().bindAddress
	c.ConnOptions().bindInterface = child.ConnOptions().bindInterface
}

func (c *Context) NewRuleMatch(id, name string) {
	if c.sharedHistory {
		c.ruleChain = slices.Clone(c.ruleChain)
		c.sharedHistory = false
	}
	c.ruleChain = append(c.ruleChain, contractconnection.MatchHistoryEntry{RuleID: id, RuleName: name})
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
	if c.sharedHistory {
		c.ruleChain = append(make([]contractconnection.MatchHistoryEntry, 0, len(c.ruleChain)+n), c.ruleChain...)
		c.sharedHistory = false
		return
	}
	c.ruleChain = slices.Grow(c.ruleChain, n)
}

// CompactRuleMatches drops reserved capacity that matching did not use. The
// chain lives as long as the connection, so a mostly empty tail is copied away.
func (c *Context) CompactRuleMatches() {
	if c.sharedHistory || cap(c.ruleChain) <= 2*len(c.ruleChain) {
		return
	}
	if len(c.ruleChain) == 0 {
		c.ruleChain = nil
		return
	}
	c.ruleChain = slices.Clone(c.ruleChain)
}

func (c *Context) AddMatchHistory(listName string, matched bool) {
	c.AddConditionHistory("", "", listName, matched)
}

func (c *Context) RecordingMatchHistory() bool { return len(c.ruleChain) > 0 }

func (c *Context) AddConditionHistory(kind, id, name string, matched bool) {
	if len(c.ruleChain) == 0 {
		return
	}
	if c.sharedHistory {
		c.ruleChain = slices.Clone(c.ruleChain)
		c.ruleChain[len(c.ruleChain)-1].History = slices.Clone(c.ruleChain[len(c.ruleChain)-1].History)
		c.sharedHistory = false
	}
	last := &c.ruleChain[len(c.ruleChain)-1]
	last.History = append(last.History, contractconnection.MatchResult{Kind: kind, ID: id, ListName: name, Matched: matched})
}

func (c *Context) SetRuleMatchTemplate(template *contractconnection.MatchTraceTemplate) {
	if len(c.ruleChain) == 0 {
		return
	}
	if c.sharedHistory {
		c.ruleChain = slices.Clone(c.ruleChain)
		c.sharedHistory = false
	}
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
		a.domainString = &str
	})

	return s
}

func (s *Context) GetDomainString() string {
	if s.addrInfo != nil && s.addrInfo.domainString != nil {
		return *s.addrInfo.domainString
	}
	return ""
}

func (s *Context) SetIPString(str string) *Context {
	if str == "" {
		return s
	}

	s.setAddrInfo(func(a *AddrInfo) {
		a.ipString = &str
	})

	return s
}

func (s *Context) GetIPString() string {
	if s.addrInfo != nil && s.addrInfo.ipString != nil {
		return *s.addrInfo.ipString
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
	s.setAddrInfo(func(a *AddrInfo) { a.selectorID, a.selectorName = new(id), new(name) })
	return s
}

func (s *Context) Selector() (id, name string) {
	if s.addrInfo == nil {
		return
	}
	if s.addrInfo.selectorID != nil {
		id = *s.addrInfo.selectorID
	}
	if s.addrInfo.selectorName != nil {
		name = *s.addrInfo.selectorName
	}
	return
}

func (s *Context) SetMatchedRule(id, name string) *Context {
	s.setAddrInfo(func(a *AddrInfo) { a.ruleID, a.ruleName = new(id), new(name) })
	return s
}

func (s *Context) MatchedRule() (id, name string) {
	if s.addrInfo == nil {
		return
	}
	if s.addrInfo.ruleID != nil {
		id = *s.addrInfo.ruleID
	}
	if s.addrInfo.ruleName != nil {
		name = *s.addrInfo.ruleName
	}
	return
}

func (s *Context) SetComponent(str string) *Context {
	if str == "" {
		return s
	}

	s.setAddrInfo(func(a *AddrInfo) {
		a.component = &str
	})

	return s
}

func (s *Context) GetComponent() string {
	if s.addrInfo != nil && s.addrInfo.component != nil {
		return *s.addrInfo.component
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
	if c.addrInfo != nil && c.addrInfo.geo != nil {
		return *c.addrInfo.geo
	}
	return ""
}

func (c *Context) SetGeo(str string) *Context {

	c.setAddrInfo(func(a *AddrInfo) {
		a.geo = &str
	})
	return c
}

func (c *Context) SetInbound(addr net.Addr) *Context {
	if addr == nil {
		return c
	}

	c.inbound = &addr

	return c
}

func (c *Context) GetInbound() net.Addr {
	if c.inbound != nil {
		return *c.inbound
	}
	return nil
}

func (c *Context) SetInboundName(name string) *Context {
	if name == "" {
		return c
	}

	c.inboundName = &name

	return c
}

func (c *Context) SetInboundID(id string) *Context { c.inboundID = new(id); return c }
func (c *Context) GetInboundID() string {
	if c.inboundID != nil {
		return *c.inboundID
	}
	return ""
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
	if c.inboundName != nil {
		return *c.inboundName
	}
	return ""
}

func (c *Context) SetFakeIP(addr net.Addr) *Context {
	if addr == nil {
		return c
	}

	c.fakeIP = &addr

	return c
}

func (c *Context) GetFakeIP() net.Addr {
	if c.fakeIP != nil {
		return *c.fakeIP
	}
	return nil
}

func (c *Context) SetHosts(addr net.Addr) *Context {
	if addr == nil {
		return c
	}

	c.hosts = &addr

	return c
}

func (c *Context) GetHosts() net.Addr {
	if c.hosts != nil {
		return *c.hosts
	}
	return nil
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
		s.protocol = &p
	})
	return c
}

func (c *Context) GetProtocol() string {
	if c.sniff != nil && c.sniff.protocol != nil {
		return *c.sniff.protocol
	}
	return ""
}

func (c *Context) SetProcess(p string, pid, uid uint) *Context {
	if p == "" && pid == 0 && uid == 0 {
		return c
	}

	c.setSniff(func(s *Sniff) {
		s.process = &p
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
	if c.sniff != nil && c.sniff.process != nil {
		return *c.sniff.process, c.sniff.processPid, c.sniff.processUid
	}
	return "", 0, 0
}

func (c *Context) GetProcessName() string {
	if c.sniff != nil && c.sniff.process != nil {
		return *c.sniff.process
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
		s.tlsServerName = &str
	})
	return c
}

func (c *Context) GetTLSServerName() string {
	if c.sniff != nil && c.sniff.tlsServerName != nil {
		return *c.sniff.tlsServerName
	}
	return ""
}

func (c *Context) SetHTTPHost(str string) *Context {
	if str == "" {
		return c
	}

	c.setSniff(func(s *Sniff) {
		s.httpHost = &str
	})
	return c
}

func (c *Context) GetHTTPHost() string {
	if c.sniff != nil && c.sniff.httpHost != nil {
		return *c.sniff.httpHost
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
