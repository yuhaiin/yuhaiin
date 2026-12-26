package resolver

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/metrics"
	"github.com/Asutorufa/yuhaiin/pkg/net/dns/fakeip"
	dnssystem "github.com/Asutorufa/yuhaiin/pkg/net/dns/system"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/trie/domain"
	"github.com/Asutorufa/yuhaiin/pkg/utils/system"
)

var ErrUnmappedFakeIP = errors.New("fakeip: address is within the synthetic pool but has no mapping")

type Fakedns struct {
	// applyMu serializes pool changes and synchronous route notifications.
	// Callbacks run outside fakeMu so they cannot block DNS on a recursive lock.
	applyMu          sync.Mutex
	rangeHandlers    map[uint64]func([2]netip.Prefix) error
	nextRangeHandler uint64
	dialer           netapi.Proxy
	upstream         netapi.Resolver
	dbPath           string
	fake             *fakeip.FakeDNS

	whitelist *domain.Fqdn[struct{}]
	skipCheck *domain.Fqdn[struct{}]

	// config is the last applied configuration; list references in it are
	// re-read when the shared lists change.
	config contractresolver.FakeDNS
	lists  atomic.Pointer[HostListSource]

	fakeMu  sync.RWMutex
	enabled atomic.Bool
}

func NewFakeDNS(dialer netapi.Proxy, upstream netapi.Resolver, dbPath string, initial ...contractresolver.FakeDNS) (*Fakedns, error) {
	ipv4Range := configuration.GetFakeIPRange("", false)
	ipv6Range := configuration.GetFakeIPRange("", true)
	if len(initial) > 0 {
		ipv4Range = configuration.GetFakeIPRange(initial[0].IPv4Range, false)
		ipv6Range = configuration.GetFakeIPRange(initial[0].IPv6Range, true)
	}

	fake, err := fakeip.NewFakeDNS(upstream, ipv4Range, ipv6Range, dbPath)
	if err != nil {
		return nil, err
	}

	f := &Fakedns{
		fake:      fake,
		dialer:    dialer,
		upstream:  upstream,
		dbPath:    dbPath,
		whitelist: domain.NewTrie[struct{}](),
		skipCheck: domain.NewTrie[struct{}](),
	}
	return f, nil
}

// Apply notifies route consumers only after the pool update succeeds. It also
// retries consumers when the ranges are unchanged (e.g. a failed route deletion).
func (f *Fakedns) Apply(c contractresolver.FakeDNS) error {
	f.applyMu.Lock()
	defer f.applyMu.Unlock()
	if err := f.apply(c); err != nil {
		return err
	}
	ranges := f.FakeIPRanges()
	var result error
	for _, handler := range f.rangeHandlers {
		result = errors.Join(result, handler(ranges))
	}
	return result
}

func (f *Fakedns) FakeIPRanges() [2]netip.Prefix {
	f.fakeMu.RLock()
	defer f.fakeMu.RUnlock()
	if f.fake == nil {
		return [2]netip.Prefix{}
	}
	return f.fake.Ranges()
}

// SubscribeFakeIPRanges supplies an initial snapshot and serializes subsequent
// notifications with registration and cancellation. A cancelled subscription
// has no callback in flight when cancellation returns.
func (f *Fakedns) SubscribeFakeIPRanges(handler func([2]netip.Prefix) error) (func(), error) {
	f.applyMu.Lock()
	defer f.applyMu.Unlock()
	ranges := f.FakeIPRanges()
	if !ranges[0].IsValid() || !ranges[1].IsValid() {
		return nil, errFakeDNSClosed
	}
	if err := handler(ranges); err != nil {
		return nil, err
	}
	if f.rangeHandlers == nil {
		f.rangeHandlers = make(map[uint64]func([2]netip.Prefix) error)
	}
	f.nextRangeHandler++
	id := f.nextRangeHandler
	f.rangeHandlers[id] = handler
	return sync.OnceFunc(func() {
		f.applyMu.Lock()
		defer f.applyMu.Unlock()
		delete(f.rangeHandlers, id)
	}), nil
}

// HostListSource reads the entries of a shared host list.
type HostListSource interface {
	HostListValues(id string) (iter.Seq[string], error)
}

// SetHostListSource sets where list references are read from and rebuilds the
// matchers that use them.
func (f *Fakedns) SetHostListSource(source HostListSource) {
	f.lists.Store(&source)
	f.RefreshHostLists()
}

// RefreshHostLists re-reads referenced shared lists. It is a no-op when the
// configuration references none.
func (f *Fakedns) RefreshHostLists() {
	f.applyMu.Lock()
	defer f.applyMu.Unlock()
	f.fakeMu.RLock()
	c := f.config
	f.fakeMu.RUnlock()
	if len(c.WhitelistListIDs) == 0 && len(c.SkipCheckListIDs) == 0 {
		return
	}
	whitelist, skipCheck := f.buildMatchers(c)
	f.fakeMu.Lock()
	if f.fake == nil {
		f.fakeMu.Unlock()
		return
	}
	f.whitelist, f.skipCheck = whitelist, skipCheck
	f.fakeMu.Unlock()
	// Cached answers may hold fake IPs for domains that are now whitelisted.
	dnssystem.RefreshCache()
}

func (f *Fakedns) buildMatchers(c contractresolver.FakeDNS) (whitelist, skipCheck *domain.Fqdn[struct{}]) {
	return f.buildMatcher(c.WhitelistListIDs), f.buildMatcher(c.SkipCheckListIDs)
}

func (f *Fakedns) buildMatcher(listIDs []string) *domain.Fqdn[struct{}] {
	d := domain.NewTrie[struct{}]()
	if len(listIDs) == 0 {
		return d
	}
	source := f.lists.Load()
	if source == nil || *source == nil {
		return d
	}
	for _, id := range listIDs {
		entries, err := (*source).HostListValues(id)
		if err != nil {
			log.Warn("load fakedns list failed", "list", id, "err", err)
			continue
		}
		for v := range entries {
			// Host lists also hold IPs and CIDRs; they never match a domain.
			if _, err := netip.ParsePrefix(v); err == nil {
				continue
			}
			if _, err := netip.ParseAddr(v); err == nil {
				continue
			}
			d.Insert(strings.ToLower(v), struct{}{})
		}
	}
	return d
}

func (f *Fakedns) apply(c contractresolver.FakeDNS) error {
	defer dnssystem.RefreshCache()

	// Lists can be large: build the matchers before blocking DNS lookups.
	whitelist, skipCheck := f.buildMatchers(c)

	f.fakeMu.Lock()
	defer f.fakeMu.Unlock()
	if f.fake == nil {
		return errFakeDNSClosed
	}

	ipRange := configuration.GetFakeIPRange(c.IPv4Range, false)
	ipv6Range := configuration.GetFakeIPRange(c.IPv6Range, true)

	// The pool is the only part that can fail: change it first, so that a
	// failed Apply leaves the running configuration as it was.
	if !f.fake.Equal(ipRange, ipv6Range) {
		if err := f.fake.Reconfigure(ipRange, ipv6Range, f.dbPath); err != nil {
			return fmt.Errorf("reload sqlite fakeip pool failed: %w", err)
		}
	}

	f.enabled.Store(c.Enabled)
	f.whitelist, f.skipCheck = whitelist, skipCheck
	f.config = c
	return nil
}

var errFakeDNSClosed = errors.New("fake DNS is closed")

// fakeDecision is a consistent snapshot of the resolver choice for one query.
type fakeDecision struct {
	resolver netapi.Resolver
	// reason is recorded in DNS history: "disabled", "whitelist",
	// "global_fakeip_enabled" or "force_fakeip".
	reason    string
	fake      bool
	enabled   bool
	skipCheck bool
}

// decide only holds fakeMu while choosing. The caller queries the returned
// resolver unlocked: a slow upstream must not block Apply or Close, and with a
// writer waiting, an upstream dialed through this dialer would deadlock when it
// takes the read lock again.
func (f *Fakedns) decide(ctx context.Context, domain string) (fakeDecision, error) {
	if !netapi.DNSCacheOnly(ctx) {
		metrics.Counter.AddDNSProcess(domain)
	}
	force := netapi.GetContext(ctx).ConnOptions().Resolver().UseFakeIP()
	domain = strings.ToLower(system.RelDomain(domain))

	f.fakeMu.RLock()
	defer f.fakeMu.RUnlock()

	_, skipCheck := f.skipCheck.Lookup(domain)
	d := fakeDecision{resolver: f.upstream, reason: "disabled", enabled: f.enabled.Load(), skipCheck: skipCheck}
	if !d.enabled && !force {
		return d, nil
	}
	if _, ok := f.whitelist.Lookup(domain); ok {
		d.reason = "whitelist"
		return d, nil
	}
	if f.fake == nil {
		return d, errFakeDNSClosed
	}
	d.resolver, d.fake, d.reason = f.fake, true, "force_fakeip"
	if d.enabled {
		d.reason = "global_fakeip_enabled"
	}
	return d, nil
}

func (f *Fakedns) LookupIP(ctx context.Context, domain string, opts ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	d, err := f.decide(ctx, domain)
	if err != nil {
		return nil, err
	}
	if d.skipCheck {
		netapi.GetContext(ctx).ConnOptions().Resolver().SetFakeIPSkipCheckUpstream(true)
	}
	return d.resolver.LookupIP(ctx, domain, opts...)
}

func (f *Fakedns) Raw(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return f.raw(ctx, req, netapi.RawDNS)
}

func (f *Fakedns) RawCached(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return f.raw(netapi.WithDNSCacheOnly(ctx), req, netapi.CachedDNS)
}

func (f *Fakedns) raw(ctx context.Context, req netapi.DNSQuestion, lookup netapi.DNSLookupFunc) (*dns.Msg, error) {
	d, err := f.decide(ctx, req.Name)
	if err != nil {
		return nil, err
	}
	skipCheck := d.skipCheck && (req.Qtype == dns.TypeAAAA || req.Qtype == dns.TypeA)
	if skipCheck {
		netapi.GetContext(ctx).ConnOptions().Resolver().SetFakeIPSkipCheckUpstream(true)
	}
	if trace := netapi.DNSTraceFromContext(ctx); trace != nil {
		force := netapi.GetContext(ctx).ConnOptions().Resolver().UseFakeIP()
		trace.FakeIPDecision(d.fake, d.enabled, force, skipCheck, d.reason)
	}
	return lookup(ctx, d.resolver, req)
}

func (f *Fakedns) Close() error {
	f.applyMu.Lock()
	defer f.applyMu.Unlock()
	f.rangeHandlers = nil
	var err error

	f.fakeMu.Lock()
	defer f.fakeMu.Unlock()

	if er := f.upstream.Close(); er != nil {
		err = errors.Join(err, er)
	}

	if f.fake != nil {
		if er := f.fake.Close(); er != nil {
			err = errors.Join(err, er)
		}
		f.fake = nil
	}

	return err
}

func (f *Fakedns) Name() string { return "fakedns" }

func (f *Fakedns) Dispatch(ctx context.Context, addr netapi.Address) (netapi.Address, error) {
	target, _, err := f.recoverDestination(ctx, addr, false)
	if err != nil {
		return nil, err
	}
	return f.dialer.Dispatch(ctx, target)
}

// RecoverDestination restores FakeIP identity without performing L4 selection.
// Callers with no error return still carry an irrevocable block marker.
func (f *Fakedns) RecoverDestination(ctx context.Context, addr netapi.Address) netapi.Address {
	return f.dispatchAddr(ctx, addr)
}

// LeaseDestination pins a synthetic destination retained by a caller such as
// a full-cone UDP session. The caller releases it when its cached mapping ends.
func (f *Fakedns) LeaseDestination(ctx context.Context, addr netapi.Address) (func(), error) {
	_, release, err := f.recoverDestination(ctx, addr, true)
	return release, err
}

// ConnWithLease preserves the FakeIP identity recovered before Gateway route
// selection while the selected outbound connection remains open.
func (f *Fakedns) ConnWithLease(ctx context.Context, addr netapi.Address, dial func() (net.Conn, error)) (net.Conn, error) {
	// Gateway selection may already have recovered the domain and applied
	// hosts mappings. Pin the original FakeIP without changing that selection.
	if original := netapi.GetContext(ctx).GetFakeIP(); original != nil {
		var err error
		addr, err = netapi.ParseSysAddr(original)
		if err != nil {
			return nil, err
		}
	}
	release, err := f.LeaseDestination(ctx, addr)
	if err != nil {
		return nil, err
	}
	conn, err := dial()
	if err != nil {
		if release != nil {
			release()
		}
		return nil, err
	}
	if release != nil {
		return &leasedFakeIPConn{Conn: conn, release: release}, nil
	}
	return conn, nil
}

type leasedFakeIPConn struct {
	net.Conn
	release func()
}

func (c *leasedFakeIPConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

type leasedFakeIPPacketConn struct {
	net.PacketConn
	release func()
}

func (c *leasedFakeIPPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.release()
	return err
}

func (f *Fakedns) Conn(ctx context.Context, addr netapi.Address) (net.Conn, error) {
	target, release, err := f.recoverDestination(ctx, addr, true)
	if err != nil {
		return nil, err
	}
	conn, err := f.dialer.Conn(ctx, target)
	if err != nil {
		if release != nil {
			release()
		}
		return nil, err
	}
	if release != nil {
		return &leasedFakeIPConn{Conn: conn, release: release}, nil
	}
	return conn, nil
}

func (f *Fakedns) PacketConn(ctx context.Context, addr netapi.Address) (net.PacketConn, error) {
	target, release, err := f.recoverDestination(ctx, addr, true)
	if err != nil {
		return nil, err
	}
	conn, err := f.dialer.PacketConn(ctx, target)
	if err != nil {
		if release != nil {
			release()
		}
		return nil, err
	}
	if release != nil {
		return &leasedFakeIPPacketConn{PacketConn: conn, release: release}, nil
	}
	return conn, nil
}

func (f *Fakedns) Ping(ctx context.Context, addr netapi.Address) (uint64, error) {
	target, release, err := f.recoverDestination(ctx, addr, true)
	if err != nil {
		return 0, err
	}
	if release != nil {
		defer release()
	}
	return f.dialer.Ping(ctx, target)
}

func (f *Fakedns) dispatchAddr(ctx context.Context, addr netapi.Address) netapi.Address {
	target, _, _ := f.recoverDestination(ctx, addr, false)
	return target
}

// recoverDestination treats an unmapped synthetic destination as invalid even
// when FakeDNS is now disabled. Never leak it to a direct/proxy outbound or
// allow a previous route-mode override to bypass the block.
func (f *Fakedns) recoverDestination(ctx context.Context, addr netapi.Address, lease bool) (netapi.Address, func(), error) {
	if addr.IsFqdn() {
		return addr, nil, nil
	}
	ipAddr, ok := addr.(netapi.IPAddress)
	if !ok {
		return addr, nil, nil
	}
	addrPort := ipAddr.AddrPort()

	f.fakeMu.RLock()
	defer f.fakeMu.RUnlock()
	if f.fake == nil || !f.fake.Contains(addrPort.Addr()) {
		return addr, nil, nil
	}

	var domain string
	var release func()
	if lease {
		domain, release, ok = f.fake.LeaseDomainFromIP(addrPort.Addr())
	} else {
		domain, ok = f.fake.GetDomainFromIP(addrPort.Addr())
	}
	store := netapi.GetContext(ctx)
	if ok {
		target, err := netapi.ParseAddressPort(addr.Network(), domain, addr.Port())
		if err == nil {
			store.SetFakeIP(addr)
			store.SetDomainString(target.String())
			return target, release, nil
		}
		if release != nil {
			release()
		}
		log.Warn("parse fakeip reverse domain failed", "domain", domain, "err", err)
	}
	store.ConnOptions().MarkUnmappedFakeIP()
	store.ConnOptions().SetRouteMode("block")
	return addr, nil, ErrUnmappedFakeIP
}
