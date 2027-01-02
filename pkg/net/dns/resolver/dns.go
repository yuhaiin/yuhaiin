package resolver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/svcb"
	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/metrics"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/netstate"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/direct"
	"github.com/Asutorufa/yuhaiin/pkg/utils/lru"
	"github.com/Asutorufa/yuhaiin/pkg/utils/singleflight"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
	"github.com/Asutorufa/yuhaiin/pkg/utils/system"
)

var (
	bootstrap1, _ = NewDoH(Config{Host: "1.1.1.1", Dialer: direct.Default})
	bootstrap2, _ = NewDoH(Config{Host: "223.5.5.5", Dialer: direct.Default})
	group, _      = NewGroup(bootstrap1, bootstrap2)
	Internet      = nopCloser{NewClient(Config{Name: "internet"}, group)}
)

type nopCloser struct {
	netapi.Resolver
}

func (n nopCloser) Close() error { return nil }
func (n nopCloser) RawCached(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return netapi.CachedDNS(ctx, n.Resolver, req)
}

func (n nopCloser) DNSCacheEntries() []netapi.DNSCacheEntry {
	provider, ok := n.Resolver.(netapi.DNSCacheProvider)
	if !ok {
		return nil
	}
	return provider.DNSCacheEntries()
}

func (n nopCloser) ClearDNSCache(domain string) int {
	provider, ok := n.Resolver.(netapi.DNSCacheProvider)
	if !ok {
		return 0
	}
	return provider.ClearDNSCache(domain)
}

func init() {
	netapi.SetBootstrap(Internet)
}

type Request struct {
	dnsRequestBytes []byte
	Question        netapi.DNSQuestion
	ID              uint16
	Truncated       bool
}

func (r *Request) Bytes() []byte { return r.dnsRequestBytes }

type TransportFunc func(context.Context, *Request) (*dns.Msg, error)

func (f TransportFunc) Do(ctx context.Context, req *Request) (*dns.Msg, error) {
	return f(ctx, req)
}

func (f TransportFunc) Close() error { return nil }

type Transport interface {
	Do(ctx context.Context, req *Request) (*dns.Msg, error)
	Close() error
}

type Config struct {
	Dialer netapi.Proxy
	Subnet netip.Prefix
	Name   string
	// Label and PublicHost identify the resolver in DNS history. PublicHost
	// must not carry credentials; callers pass a redacted form.
	Label      string
	PublicHost string
	Host       string
	Servername string
	Type       string
}

func (c *Config) serverName(u *url.URL) string {
	if c.Servername == "" {
		return u.Hostname()
	}

	return c.Servername
}

var dnsMap syncmap.SyncMap[string, func(Config) (Transport, error)]

func New(config Config) (netapi.Resolver, error) {
	if config.Type == "" {
		config.Type = "udp"
	}
	f, ok := dnsMap.Load(config.Type)
	if !ok {
		return nil, fmt.Errorf("no dns type %v process found", config.Type)
	}

	if config.Dialer == nil {
		config.Dialer = direct.Default
	}
	dialer, err := f(config)
	if err != nil {
		return nil, err
	}

	return NewClient(config, dialer), nil
}

func Register(tYPE string, f func(Config) (Transport, error)) {
	if f != nil {
		dnsMap.Store(tYPE, f)
	}
}

var _ netapi.Resolver = (*client)(nil)
var _ netapi.DNSCacheProvider = (*client)(nil)

func CacheKeyFromQuestion(q netapi.DNSQuestion) string {
	var digits [5]byte
	typ := strconv.AppendUint(digits[:0], uint64(q.Qtype), 10)
	return strings.ToLower(q.Name) + ":" + string(typ)
}

type client struct {
	edns0             dns.EDNS0
	dialer            Transport
	rawStore          *lru.SyncLru[string, *dns.Msg]
	config            Config
	rawSingleflight   singleflight.GroupSync[string, *dns.Msg]
	refreshBackground syncmap.SyncMap[string, struct{}]
	refreshSlots      chan struct{}
	refreshContext    context.Context
	cancelRefresh     context.CancelFunc
}

func NewClient(config Config, dialer Transport) netapi.Resolver {
	var subnet *dns.SUBNET
	if config.Subnet.IsValid() {
		subnet = &dns.SUBNET{}

		ip := config.Subnet.Masked().Addr()
		if ip.Is6() { // family https://www.iana.org/assignments/address-family-numbers/address-family-numbers.xhtml
			subnet.Family = 2 // family ipv6 2
		} else {
			subnet.Family = 1 // family ipv4 1
		}

		subnet.Netmask = uint8(config.Subnet.Bits())
		subnet.Address = ip
	}
	var edns0 dns.EDNS0
	if subnet != nil {
		edns0 = subnet
	}

	refreshContext, cancelRefresh := context.WithCancel(context.Background())
	c := &client{
		refreshContext: refreshContext,
		cancelRefresh:  cancelRefresh,
		refreshSlots:   make(chan struct{}, backgroundRefreshLimit),
		dialer:         dialer,
		config:         config,
		rawStore: lru.NewSyncLru(
			lru.WithCapacity[string, *dns.Msg](int(configuration.DNSCache)),
			lru.WithDefaultTimeout[string, *dns.Msg](time.Second*600),
		),
		edns0: edns0,
	}

	return c
}

var waitGroupPool = sync.Pool{New: func() any { return &sync.WaitGroup{} }}

func getWaitGroup() *sync.WaitGroup   { return waitGroupPool.Get().(*sync.WaitGroup) }
func putWaitGroup(wg *sync.WaitGroup) { waitGroupPool.Put(wg) }

func (c *client) LookupIP(ctx context.Context, domain string, opts ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	opt := &netapi.LookupIPOption{}

	for _, optf := range opts {
		optf(opt)
	}

	// only ipv6/ipv4
	switch opt.Mode {
	case netapi.ResolverModePreferIPv4:
		log.Debug("lookup ipv4 only", "domain", domain)
		ips, err := c.lookupIP(ctx, domain, dns.TypeA)
		return &netapi.IPs{A: ips}, err
	case netapi.ResolverModePreferIPv6:
		log.Debug("lookup ipv6 only", "domain", domain)
		ips, err := c.lookupIP(ctx, domain, dns.TypeAAAA)
		return &netapi.IPs{AAAA: ips}, err
	case netapi.ResolverModeNoSpecified:
	}

	log.Debug("lookup ipv4 and ipv6", "domain", domain)

	// A cached answer needs no goroutine. If it is gone by the time it is read,
	// the lookups only run one after the other.
	question := netapi.DNSQuestion{Name: system.AbsDomain(domain), Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if _, _, cached := c.rawStore.LoadOptimistically(CacheKeyFromQuestion(question)); cached {
		a, aerr := c.lookupIP(ctx, domain, dns.TypeA)
		aaaa, aaaaerr := c.lookupIP(ctx, domain, dns.TypeAAAA)
		if aerr != nil && aaaaerr != nil {
			return nil, mergerError(aerr, aaaaerr)
		}
		return &netapi.IPs{A: a, AAAA: aaaa}, nil
	}

	wg := getWaitGroup()
	defer putWaitGroup(wg)

	var a []net.IP
	var aerr error

	wg.Go(func() { a, aerr = c.lookupIP(ctx, domain, dns.TypeA) })

	resp, aaaaerr := c.lookupIP(ctx, domain, dns.TypeAAAA)

	wg.Wait()

	if aerr != nil && aaaaerr != nil {
		return nil, mergerError(aerr, aaaaerr)
	}

	return &netapi.IPs{A: a, AAAA: resp}, nil
}

func mergerError(i4err, i6err error) error {
	i4e, ok4 := errors.AsType[*net.DNSError](i4err)
	i6e, ok6 := errors.AsType[*net.DNSError](i6err)

	if !ok4 || !ok6 {
		return fmt.Errorf("ipv6: %w, ipv4: %w", i6err, i4err)
	}

	if i4e.Err == i6e.Err {
		return i4e
	}

	return fmt.Errorf("ipv6: %w, ipv4: %w", i6err, i4err)
}

func (c *client) traceInfo() netapi.DNSServerInfo {
	return netapi.DNSServerInfo{Resolver: c.config.Name, Label: c.config.Label, Server: c.config.PublicHost, Type: c.config.Type}
}

// The trace helpers stay out of line: the query path runs on fresh
// goroutines, and keeping their temporaries out of its frames avoids stack
// growth when history is disabled.
//
//go:noinline
func (c *client) traceCache(ctx context.Context, req netapi.DNSQuestion, hit, stale bool) {
	if trace := netapi.DNSTraceFromContext(ctx); trace != nil {
		trace.RecordCache(req, c.traceInfo(), hit, stale)
	}
}

// traceShared marks a waiter that received another request's upstream answer.
// The owner of a shared exchange recorded its own attempts, which win.
//
//go:noinline
func (c *client) traceShared(ctx context.Context, req netapi.DNSQuestion) {
	if trace := netapi.DNSTraceFromContext(ctx); trace != nil {
		trace.RecordShared(req, c.traceInfo())
	}
}

//go:noinline
func (c *client) traceAttempt(ctx context.Context, request *Request, startedNano int64, err error, msg *dns.Msg) {
	if trace := netapi.DNSTraceFromContext(ctx); trace != nil {
		transport := c.config.Type
		if request.Truncated {
			transport += "+tc-retry"
		}
		trace.RecordAttempt(request.Question, c.traceInfo(), transport, time.Unix(0, startedNano), err, msg)
	}
}

//go:noinline
func traceFailure(ctx context.Context, stage, reason string, err error) {
	netapi.DNSTraceFromContext(ctx).Fail(netapi.ClassifyDNSError(err), stage, reason, err)
}

func (c *client) queryWithMetrics(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	metrics.Counter.AddDnsQuery(c.config.Name)
	now := system.CheapNowNano()
	msg, err := c.query(ctx, req)
	if err == nil {
		metrics.Counter.AddDnsQueryDuration(c.config.Name, time.Duration(system.CheapNowNano()-now))
	} else {
		if errors.Is(err, netstate.ErrInvalidated) {
			netstate.DNSCancellations.Inc()
		}
		metrics.Counter.AddDnsQueryError(c.config.Name)
	}
	return msg, err
}

func (c *client) query(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	dialer := c.dialer

	reqMsg := &dns.Msg{
		ID:                 dns.ID(),
		Response:           false,
		Opcode:             0,
		Authoritative:      false,
		Truncated:          false,
		RecursionDesired:   true,
		RecursionAvailable: false,
		Rcode:              0,
		UDPSize:            8192,
		Question:           []dns.RR{req.RR()},
	}
	if c.edns0 != nil {
		reqMsg.Pseudo = []dns.RR{c.edns0.Clone()}
	}
	bytes, err := netapi.PackDNSWire(reqMsg)
	if err != nil {
		return nil, err
	}

	var msg *dns.Msg

	var started int64 // zero while untraced: no clock read
	for _, v := range []bool{false, true} {
		// A new Request per attempt: a transport such as Group can still be
		// reading the previous one after Do returns.
		request := &Request{
			dnsRequestBytes: bytes,
			Question:        req,
			ID:              reqMsg.ID,
			Truncated:       v,
		}

		if netapi.DNSTraceFromContext(ctx) != nil {
			started = time.Now().UnixNano()
		}
		msg, err = dialer.Do(ctx, request)
		if started != 0 {
			c.traceAttempt(ctx, request, started, err, msg)
		}
		if err != nil {
			return nil, fmt.Errorf("dns client do failed: %w", err)
		}

		if msg.ID != reqMsg.ID {
			return nil, fmt.Errorf("id not match")
		}

		if !msg.Truncated {
			break
		}

		// If TC is set, the choice of records in the answer (if any)
		// do not really matter much as the client is supposed to
		// just discard the message and retry over TCP, anyway.
		//
		// https://serverfault.com/questions/991520/how-is-truncation-performed-in-dns-according-to-rfc-1035
	}

	ttl := cacheTTL(msg)

	if req.Qtype == dns.TypeHTTPS {
		// Cache hints for A/AAAA lookup without modifying real HTTPS answers.
		c.cacheIpHint(req, msg)
	}

	log.Select(slog.LevelDebug).PrintFunc("resolve domain", func() []any {
		args := []any{
			slog.String("resolver", c.config.Name),
			slog.Any("host", req.Name),
			slog.Any("type", dnsutil.TypeToString(req.Qtype)),
			slog.Any("code", msg.Rcode),
			slog.Any("ttl", ttl),
		}
		return args
	})

	if ttl > 1 {
		msg.Question = nil
		c.rawStore.AddWithTimeout(CacheKeyFromQuestion(req), msg, time.Duration(ttl)*time.Second)
	}

	return msg, nil
}

// cacheTTL returns how many seconds msg may be cached, 0 when it must not be.
func cacheTTL(msg *dns.Msg) uint32 {
	// Failures such as SERVFAIL or REFUSED say nothing about the name; caching
	// them would extend a short upstream outage and replace a stale good answer.
	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		return 0
	}

	ttl := uint32(300) // upper bound for negative answers
	if len(msg.Answer) > 0 {
		ttl = msg.Answer[0].Header().TTL
		for _, rr := range msg.Answer[1:] {
			ttl = min(ttl, rr.Header().TTL)
		}
	}

	// An SOA in the authority section marks a negative answer (RFC 2308),
	// including one that follows a CNAME chain in the answer section.
	for _, rr := range msg.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			ttl = min(ttl, soa.Hdr.TTL, soa.Minttl)
		}
	}
	return ttl
}

// Preserve upstream HTTPS/SVCB wire semantics for real DNS clients. Hints may
// inform the A/AAAA lookup cache, but removing them globally would alter DNS
// replies even when FakeIP is disabled. FakeDNS rewrites its own response only.
func (c *client) cacheIpHint(req netapi.DNSQuestion, msg *dns.Msg) {
	for _, rr := range msg.Answer {
		https, ok := rr.(*dns.HTTPS)
		if !ok || https.Priority == 0 {
			continue
		}
		for _, v := range https.Value {
			switch v.(type) {
			case *svcb.IPV4HINT, *svcb.IPV6HINT:
				c.iphintToCache(req.Name, rr.Header().TTL, v)
			}
		}
	}
}

func (c *client) iphintToCache(name string, ttl uint32, vv svcb.Pair) {
	if ttl <= 1 {
		return
	}
	var qtype uint16
	var answers []dns.RR
	switch z := vv.(type) {
	case *svcb.IPV4HINT:
		qtype = dns.TypeA
		for _, v := range z.Hint {
			answers = append(answers, &dns.A{
				Hdr: dns.Header{
					Name:  name,
					TTL:   ttl,
					Class: dns.ClassINET,
				},
				Addr: v,
			})
		}
	case *svcb.IPV6HINT:
		qtype = dns.TypeAAAA
		for _, v := range z.Hint {
			answers = append(answers, &dns.AAAA{
				Hdr: dns.Header{
					Name:  name,
					TTL:   ttl,
					Class: dns.ClassINET,
				},
				Addr: v,
			})
		}
	default:
		return
	}

	if len(answers) == 0 {
		return
	}

	req := netapi.DNSQuestion{
		Name:   name,
		Qtype:  qtype,
		Qclass: dns.ClassINET,
	}
	// A hint must not replace a live answer of the A/AAAA query itself.
	c.rawStore.LoadOrAddWithTimeout(CacheKeyFromQuestion(req), func() *dns.Msg {
		return &dns.Msg{
			ID:                 0,
			Response:           true,
			Opcode:             0,
			Authoritative:      false,
			Truncated:          false,
			RecursionDesired:   true,
			RecursionAvailable: true,
			Rcode:              dns.RcodeSuccess,
			Question:           []dns.RR{req.RR()},
			Answer:             answers,
		}
	},
		time.Duration(ttl)*time.Second,
	)
}

func (c *client) Raw(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return c.rawResponse(ctx, req, false)
}

func (c *client) RawCached(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return c.rawResponse(ctx, req, true)
}

func (c *client) rawResponse(ctx context.Context, req netapi.DNSQuestion, cachedOnly bool) (*dns.Msg, error) {
	rawmsg, err := c.rawWithCache(ctx, req, cachedOnly)
	if err != nil {
		return nil, err
	}

	rawmsg = rawmsg.Copy()
	// Msg.Copy shares its wire buffer. Each caller packs its own ID and may
	// encode concurrently with other cache hits, so borrow only the records.
	rawmsg.Data = nil
	rawmsg.Question = []dns.RR{req.RR()}
	return rawmsg, nil
}

func (c *client) raw(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return c.rawWithCache(ctx, req, false)
}

// queryAbandonedError marks a shared query that ended because the caller that
// ran it went away, which says nothing about the upstream.
type queryAbandonedError struct{ error }

func (e *queryAbandonedError) Unwrap() error { return e.error }

// queryShared runs at most one upstream query per question. Waiters do not
// inherit the cancellation of the caller running it: one of them takes over.
// The query is not detached from its caller, because it uses that caller's
// request state.
func (c *client) queryShared(ctx context.Context, key string, query func(context.Context) (*dns.Msg, error)) (*dns.Msg, error, bool) {
	for {
		owner := false
		msg, err, shared := c.rawSingleflight.Do(ctx, key, func(ctx context.Context) (*dns.Msg, error) {
			owner = true
			msg, err := query(ctx)
			if err != nil && ctx.Err() != nil {
				err = &queryAbandonedError{err}
			}
			return msg, err
		})
		if _, abandoned := errors.AsType[*queryAbandonedError](err); abandoned && !owner && ctx.Err() == nil {
			// Another waiter may already have finished the takeover.
			if msg, ok := c.rawStore.Load(key); ok {
				return msg, nil, true
			}
			continue
		}
		return msg, err, shared
	}
}

func (c *client) rawWithCache(ctx context.Context, req netapi.DNSQuestion, cachedOnly bool) (*dns.Msg, error) {
	cachedOnly = cachedOnly || netapi.DNSCacheOnly(ctx)
	if !system.IsDomainName(req.Name) {
		return nil, fmt.Errorf("invalid domain: %s", req.Name)
	}

	if req.Qclass == 0 {
		req.Qclass = dns.ClassINET
	}

	cacheKey := CacheKeyFromQuestion(req)

	rawmsg, expired, ok := c.rawStore.LoadOptimistically(cacheKey)
	if ok {
		c.traceCache(ctx, req, true, expired)
	} else {
		if cachedOnly {
			return nil, netapi.ErrDNSCacheMiss
		}
		var err error
		var shared bool
		rawmsg, err, shared = c.queryShared(ctx, cacheKey, func(ctx context.Context) (*dns.Msg, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			c.traceCache(ctx, req, false, false)
			queryCtx, limiter, err := netapi.AcquireDNSQuery(ctx)
			if err != nil {
				traceFailure(ctx, netapi.DNSStageAdmission, "upstream_permit_wait", err)
				return nil, err
			}
			if limiter != nil {
				defer limiter.Release(1)
			}
			msg, err := c.queryWithMetrics(queryCtx, req)
			if err != nil {
				return nil, fmt.Errorf("query with metrics failed: %w", err)
			}
			return msg, nil
		})
		if shared {
			c.traceShared(ctx, req)
		}
		if err != nil {
			return nil, err
		}
	}

	if expired {
		c.refresh(ctx, req, cacheKey)
	}

	return rawmsg, nil
}

func (c *client) lookupIP(ctx context.Context, domain string, reqType uint16) ([]net.IP, error) {
	if len(domain) == 0 {
		return nil, fmt.Errorf("empty domain")
	}

	metrics.Counter.AddLookupIP(reqType)

	domain = system.AbsDomain(domain)

	rawmsg, err := c.raw(ctx, netapi.DNSQuestion{
		Name:   domain,
		Qtype:  uint16(reqType),
		Qclass: dns.ClassINET,
	})
	if err != nil {
		metrics.Counter.AddLookupIPFailed("RAWFAIL", reqType)
		return nil, fmt.Errorf("send dns message failed: %w", err)
	}

	if rawmsg.Rcode != dns.RcodeSuccess {
		metrics.Counter.AddLookupIPFailed(dnsutil.RcodeToString(rawmsg.Rcode), reqType)
		return nil, &net.DNSError{
			Err:         dnsutil.RcodeToString(rawmsg.Rcode),
			Server:      c.config.Host,
			Name:        domain,
			IsNotFound:  true,
			IsTemporary: true,
		}
	}

	var ips []net.IP

	switch uint16(reqType) {
	case dns.TypeA:
		ips = make([]net.IP, 0, len(rawmsg.Answer))

		for _, v := range rawmsg.Answer {
			if dns.RRToType(v) != dns.TypeA {
				continue
			}

			ips = append(ips, v.(*dns.A).Addr.AsSlice())
		}
	case dns.TypeAAAA:
		ips = make([]net.IP, 0, len(rawmsg.Answer))

		for _, v := range rawmsg.Answer {
			if dns.RRToType(v) != dns.TypeAAAA {
				continue
			}

			ips = append(ips, v.(*dns.AAAA).Addr.AsSlice())
		}
	}

	if len(ips) == 0 {
		metrics.Counter.AddLookupIPFailed("ZEROIP", reqType)
		return nil, &net.DNSError{
			Err:         "no such host",
			Server:      c.config.Host,
			Name:        domain,
			IsNotFound:  true,
			IsTemporary: true,
		}
	}

	return ips, nil
}

func (c *client) Close() error {
	c.cancelRefresh()
	return c.dialer.Close()
}

func (c *client) Name() string { return c.config.Name }

func (c *client) DNSCacheEntries() []netapi.DNSCacheEntry {
	entries := make([]netapi.DNSCacheEntry, 0, c.rawStore.Len())
	c.rawStore.RangeWithExpiration(func(key string, msg *dns.Msg, expiresIn time.Duration) bool {
		name, typeText, found := strings.CutLast(key, ":")
		if !found || name == "" {
			return true
		}
		qtype, err := strconv.ParseUint(typeText, 10, 16)
		if err != nil {
			return true
		}
		entries = append(entries, netapi.DNSCacheEntry{
			Question: netapi.DNSQuestion{
				Name:   name,
				Qtype:  uint16(qtype),
				Qclass: dns.ClassINET,
			},
			Message:   msg,
			ExpiresIn: expiresIn,
		})
		return true
	})
	// Cached messages are immutable. Copy them for the caller without blocking
	// queries on the cache.
	for i := range entries {
		entries[i].Message = cloneDNSMessage(entries[i].Message)
	}
	return entries
}

func cloneDNSMessage(msg *dns.Msg) *dns.Msg {
	cloned := msg.Copy()
	cloned.Question = cloneDNSRecords(msg.Question)
	cloned.Answer = cloneDNSRecords(msg.Answer)
	cloned.Ns = cloneDNSRecords(msg.Ns)
	cloned.Extra = cloneDNSRecords(msg.Extra)
	cloned.Pseudo = cloneDNSRecords(msg.Pseudo)
	cloned.Data = slices.Clone(msg.Data)
	return cloned
}

func cloneDNSRecords(records []dns.RR) []dns.RR {
	cloned := slices.Clone(records)
	for i, record := range cloned {
		if https, ok := record.(*dns.HTTPS); ok {
			// HTTPS promotes SVCB.Clone, which returns an SVCB RR.
			svcb := https.SVCB.Clone().(*dns.SVCB)
			cloned[i] = &dns.HTTPS{SVCB: *svcb}
			continue
		}
		if cloner, ok := record.(dns.Cloner); ok {
			cloned[i] = cloner.Clone()
		}
	}
	return cloned
}

func (c *client) ClearDNSCache(domain string) int {
	domain = canonicalCacheDomain(domain)
	if domain == "" {
		return 0
	}

	keys := make([]string, 0)
	c.rawStore.Range(func(key string, _ *dns.Msg) bool {
		name, _, found := strings.CutLast(key, ":")
		if !found || name == "" || canonicalCacheDomain(name) != domain {
			return true
		}
		keys = append(keys, key)
		return true
	})
	for _, key := range keys {
		c.rawStore.Delete(key)
	}
	return len(keys)
}

func canonicalCacheDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}
