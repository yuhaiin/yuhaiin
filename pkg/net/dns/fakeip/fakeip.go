package fakeip

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/svcb"
	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/utils/system"
)

type pool interface {
	Prefix() netip.Prefix
	GetDomainFromIP(ip netip.Addr) (string, bool)
	GetFakeIPForDomain(s string) netip.Addr
	CachedFakeIPForDomain(s string) (netip.Addr, bool)
	LeaseDomainFromIP(ip netip.Addr) (string, func(), bool)
}

type closePool interface {
	Close() error
}

var _ netapi.Resolver = (*FakeDNS)(nil)

type FakeDNS struct {
	netapi.Resolver
	ipv4 pool
	ipv6 pool

	// poolMu lets Reconfigure replace a pool while Raw and LookupIP run. It is
	// held for pool access only, never across an upstream lookup.
	poolMu sync.RWMutex
}

// maxPoolEntries bounds the stored mappings of each address family. It is the
// size of the default IPv4 range.
const maxPoolEntries = 1 << 16

// allocateIPv4 returns an invalid address if the pool is exhausted. A cache-only
// query gets [netapi.ErrDNSCacheMiss] instead of waiting for the database.
func (f *FakeDNS) allocateIPv4(ctx context.Context, domain string) (netip.Addr, error) {
	f.poolMu.RLock()
	defer f.poolMu.RUnlock()
	return allocate(ctx, f.ipv4, domain)
}

func (f *FakeDNS) allocateIPv6(ctx context.Context, domain string) (netip.Addr, error) {
	f.poolMu.RLock()
	defer f.poolMu.RUnlock()
	return allocate(ctx, f.ipv6, domain)
}

func allocate(ctx context.Context, p pool, domain string) (netip.Addr, error) {
	if !netapi.DNSCacheOnly(ctx) {
		return p.GetFakeIPForDomain(domain), nil
	}
	if ip, ok := p.CachedFakeIPForDomain(domain); ok {
		return ip, nil
	}
	return netip.Addr{}, netapi.ErrDNSCacheMiss
}

func NewFakeDNS(upStreamDo netapi.Resolver, ipRange netip.Prefix, ipv6Range netip.Prefix, dbPath string) (*FakeDNS, error) {
	ipv4, err := NewSQLiteFakeIPPool(dbPath, ipRange, maxPoolEntries)
	if err != nil {
		return nil, fmt.Errorf("open sqlite fakeip ipv4 pool failed: %w", err)
	}

	ipv6, err := NewSQLiteFakeIPPool(dbPath, ipv6Range, maxPoolEntries)
	if err != nil {
		_ = ipv4.Close()
		return nil, fmt.Errorf("open sqlite fakeip ipv6 pool failed: %w", err)
	}

	return &FakeDNS{
		Resolver: upStreamDo,
		ipv4:     ipv4,
		ipv6:     ipv6,
	}, nil
}

// Reconfigure retains unchanged pools, including their active connection leases.
// Raw and LookupIP may run concurrently. The caller must serialize it against
// every other method.
func (f *FakeDNS) Reconfigure(ipv4Range, ipv6Range netip.Prefix, dbPath string) error {
	var next4, next6 *SQLiteFakeIPPool
	if ipv4Range.Masked() != f.ipv4.Prefix() {
		var err error
		next4, err = NewSQLiteFakeIPPool(dbPath, ipv4Range, maxPoolEntries)
		if err != nil {
			return fmt.Errorf("open sqlite fakeip ipv4 pool failed: %w", err)
		}
	}
	if ipv6Range.Masked() != f.ipv6.Prefix() {
		var err error
		next6, err = NewSQLiteFakeIPPool(dbPath, ipv6Range, maxPoolEntries)
		if err != nil {
			if next4 != nil {
				_ = next4.Close()
			}
			return fmt.Errorf("open sqlite fakeip ipv6 pool failed: %w", err)
		}
	}
	old4, old6 := f.ipv4, f.ipv6
	f.poolMu.Lock()
	if next4 != nil {
		f.ipv4 = next4
	}
	if next6 != nil {
		f.ipv6 = next6
	}
	f.poolMu.Unlock()
	if next4 != nil {
		if closer, ok := old4.(closePool); ok {
			_ = closer.Close()
		}
	}
	if next6 != nil {
		if closer, ok := old6.(closePool); ok {
			_ = closer.Close()
		}
	}
	return nil
}

func (f *FakeDNS) Close() error {
	var err error
	if closer, ok := f.ipv4.(closePool); ok {
		err = errors.Join(err, closer.Close())
	}
	if closer, ok := f.ipv6.(closePool); ok {
		err = errors.Join(err, closer.Close())
	}
	return err
}

// Ranges returns the prefixes used by the active pools.
func (f *FakeDNS) Ranges() [2]netip.Prefix {
	return [2]netip.Prefix{f.ipv4.Prefix().Masked(), f.ipv6.Prefix().Masked()}
}

func (f *FakeDNS) Equal(ipRange, ipv6Range netip.Prefix) bool {
	return ipRange.Masked() == f.ipv4.Prefix().Masked() && ipv6Range.Masked() == f.ipv6.Prefix().Masked()
}

func (f *FakeDNS) Contains(addr netip.Addr) bool {
	addr = addr.Unmap()
	return f.ipv4.Prefix().Contains(addr) || f.ipv6.Prefix().Contains(addr)
}

// canonicalDomain returns the form of a name that keys the pool: names are
// case-insensitive and one name must not own several addresses.
func canonicalDomain(name string) string {
	return strings.ToLower(system.RelDomain(name))
}

func (f *FakeDNS) LookupIP(ctx context.Context, domain string, opts ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	name := canonicalDomain(domain)
	if name == "" || !system.IsDomainName(domain) {
		return nil, &net.DNSError{Name: domain, Err: "no such host", IsNotFound: true}
	}
	domain = name

	opt := &netapi.LookupIPOption{}
	for _, optf := range opts {
		optf(opt)
	}
	result := &netapi.IPs{}
	if opt.Mode != netapi.ResolverModePreferIPv6 {
		ip, err := f.allocateIPv4(ctx, domain)
		if err != nil {
			return nil, err
		}
		if !ip.Is4() {
			return nil, fmt.Errorf("fakeip: cannot allocate IPv4 for %q", domain)
		}
		result.A = []net.IP{ip.AsSlice()}
	}
	if opt.Mode != netapi.ResolverModePreferIPv4 {
		ip, err := f.allocateIPv6(ctx, domain)
		if err != nil {
			return nil, err
		}
		if !ip.Is6() {
			return nil, fmt.Errorf("fakeip: cannot allocate IPv6 for %q", domain)
		}
		result.AAAA = []net.IP{ip.AsSlice()}
	}
	return result, nil
}

func (f *FakeDNS) newAnswerMessage(req netapi.DNSQuestion, code int, resource ...func(dns.Header) dns.RR) *dns.Msg {
	msg := netapi.NewDNSMsg(req)
	msg.RecursionDesired = false
	msg.Rcode = uint16(code)

	if len(resource) == 0 {
		return msg
	}

	for _, resource := range resource {
		msg.Answer = append(msg.Answer, resource(dns.Header{
			Name:  req.Name,
			Class: dns.ClassINET,
			TTL:   40,
		}))
	}

	return msg
}

func (f *FakeDNS) Raw(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return f.raw(ctx, req, netapi.RawDNS)
}

func (f *FakeDNS) RawCached(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return f.raw(ctx, req, netapi.CachedDNS)
}

// traceResult records what the pool really returned for the client question.
func (f *FakeDNS) traceResult(ctx context.Context, status string, ipv4, ipv6 netip.Addr, err error) {
	if trace := netapi.DNSTraceFromContext(ctx); trace != nil {
		f.poolMu.RLock()
		prefix4, prefix6 := f.ipv4.Prefix(), f.ipv6.Prefix()
		f.poolMu.RUnlock()
		trace.FakeIPResult(status, ipv4, ipv6, prefix4, prefix6, err)
	}
}

func (f *FakeDNS) raw(ctx context.Context, req netapi.DNSQuestion, lookup netapi.DNSLookupFunc) (*dns.Msg, error) {
	switch req.Qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypePTR, dns.TypeHTTPS:
	default:
		f.traceResult(ctx, "not_applicable_qtype", netip.Addr{}, netip.Addr{}, nil)
		return lookup(ctx, f.Resolver, req)
	}

	if !system.IsDomainName(req.Name) {
		netapi.DNSTraceFromContext(ctx).SetSource(netapi.DNSResolutionLocal)
		f.traceResult(ctx, "invalid_name", netip.Addr{}, netip.Addr{}, nil)
		return f.newAnswerMessage(req, dns.RcodeNameError), nil
	}

	domain := canonicalDomain(req.Name)
	if domain == "" { // the root has no address of its own
		f.traceResult(ctx, "not_applicable_root", netip.Addr{}, netip.Addr{}, nil)
		return lookup(ctx, f.Resolver, req)
	}

	if net.ParseIP(domain) != nil {
		f.traceResult(ctx, "not_applicable_ip_literal", netip.Addr{}, netip.Addr{}, nil)
		return lookup(ctx, f.Resolver, req)
	}

	switch req.Qtype {
	case dns.TypePTR:
		ip, err := RetrieveIPFromPtr(req.Name)
		if err != nil {
			netapi.DNSTraceFromContext(ctx).SetSource(netapi.DNSResolutionLocal)
			f.traceResult(ctx, "invalid_ptr", netip.Addr{}, netip.Addr{}, nil)
			return f.newAnswerMessage(req, dns.RcodeNameError), nil
		}

		domain, err := f.LookupPtr(ip)
		if err != nil {
			f.traceResult(ctx, "ptr_not_fakeip", netip.Addr{}, netip.Addr{}, nil)
			return lookup(ctx, f.Resolver, req)
		}
		netapi.DNSTraceFromContext(ctx).SetSource(netapi.DNSResolutionFakeIP)
		f.traceResult(ctx, "reverse_mapping", netip.Addr{}, netip.Addr{}, nil)

		msg := f.newAnswerMessage(
			req,
			dns.RcodeSuccess,
			func(header dns.Header) dns.RR {
				return &dns.PTR{
					Hdr: header,
					Ptr: system.AbsDomain(domain),
				}
			},
		)
		return msg, nil

	case dns.TypeHTTPS:
		msg, err := lookup(ctx, f.Resolver, req)
		if err != nil || msg == nil || msg.Rcode != dns.RcodeSuccess {
			return msg, err
		}
		// AliasMode has no SvcParams. Do not synthesize hints unless there
		// is a ServiceMode record to rewrite.
		hasService, needsHints := httpsServiceRecords(msg.Answer, req.Name)
		if !hasService {
			f.traceResult(ctx, "no_service_record", netip.Addr{}, netip.Addr{}, nil)
			if extra := discardAddresses(msg.Extra); len(extra) != len(msg.Extra) {
				msg = msg.Copy()
				msg.Extra = extra
			}
			return msg, nil
		}
		if !needsHints {
			// Every service is at another name, which has its own FakeIP.
			msg = msg.Copy()
			rewriteHTTPSHints(msg, req.Name, netip.Addr{}, netip.Addr{})
			f.traceResult(ctx, "no_matching_target", netip.Addr{}, netip.Addr{}, nil)
			return msg, nil
		}
		ipv4, err := f.allocateIPv4(ctx, domain)
		if err != nil {
			return nil, err
		}
		if !ipv4.Is4() {
			f.allocationFailed(ctx, "IPv4", domain)
			return f.newAnswerMessage(req, dns.RcodeServerFailure), nil
		}
		var ipv6 netip.Addr
		if configuration.IPv6.Load() {
			ipv6, err = f.allocateIPv6(ctx, domain)
			if err != nil {
				return nil, err
			}
			if !ipv6.Is6() {
				f.allocationFailed(ctx, "IPv6", domain)
				return f.newAnswerMessage(req, dns.RcodeServerFailure), nil
			}
		}
		msg = msg.Copy() // Never mutate a message shared with upstream cache.
		rewriteHTTPSHints(msg, req.Name, ipv4, ipv6)
		f.traceResult(ctx, "allocated_hints", ipv4, ipv6, nil)
		return msg, nil

	case dns.TypeAAAA:
		if !configuration.IPv6.Load() {
			netapi.DNSTraceFromContext(ctx).SetSource(netapi.DNSResolutionLocal)
			f.traceResult(ctx, "ipv6_disabled", netip.Addr{}, netip.Addr{}, nil)
			return f.newAnswerMessage(req, dns.RcodeSuccess), nil
		}

		if !netapi.GetContext(ctx).ConnOptions().Resolver().FakeIPSkipCheckUpstream() {
			msg, err := lookup(ctx, f.Resolver, req)
			if err != nil {
				f.traceLookupFailure(ctx, err)
				return nil, err
			}

			if !f.existAnswer(msg, dns.TypeAAAA) {
				f.traceResult(ctx, "upstream_no_answer", netip.Addr{}, netip.Addr{}, nil)
				return msg, nil
			}
		}

		ip, err := f.allocateIPv6(ctx, domain)
		if err != nil {
			return nil, err
		}
		if !ip.Is6() {
			f.allocationFailed(ctx, "IPv6", domain)
			return f.newAnswerMessage(req, dns.RcodeServerFailure), nil
		}
		f.traceResult(ctx, "allocated", netip.Addr{}, ip, nil)

		return f.newAnswerMessage(req, dns.RcodeSuccess, func(header dns.Header) dns.RR {
			return &dns.AAAA{
				Hdr:  header,
				Addr: ip,
			}
		}), nil

	case dns.TypeA:
		if !netapi.GetContext(ctx).ConnOptions().Resolver().FakeIPSkipCheckUpstream() {
			msg, err := lookup(ctx, f.Resolver, req)
			if err != nil {
				f.traceLookupFailure(ctx, err)
				return nil, err
			}

			if !f.existAnswer(msg, dns.TypeA) {
				f.traceResult(ctx, "upstream_no_answer", netip.Addr{}, netip.Addr{}, nil)
				return msg, nil
			}
		}

		ip, err := f.allocateIPv4(ctx, domain)
		if err != nil {
			return nil, err
		}
		if !ip.Is4() {
			f.allocationFailed(ctx, "IPv4", domain)
			return f.newAnswerMessage(req, dns.RcodeServerFailure), nil
		}
		f.traceResult(ctx, "allocated", ip, netip.Addr{}, nil)

		return f.newAnswerMessage(req, dns.RcodeSuccess, func(header dns.Header) dns.RR {
			return &dns.A{
				Hdr:  header,
				Addr: ip,
			}
		}), nil
	}

	return lookup(ctx, f.Resolver, req)
}

// traceLookupFailure ignores the cache-only probe's miss: the queued request
// repeats the check against the upstream.
func (f *FakeDNS) traceLookupFailure(ctx context.Context, err error) {
	if !errors.Is(err, netapi.ErrDNSCacheMiss) {
		f.traceResult(ctx, "upstream_check_failed", netip.Addr{}, netip.Addr{}, err)
	}
}

// allocationFailed keeps the cause of the SERVFAIL the client receives.
func (f *FakeDNS) allocationFailed(ctx context.Context, family, domain string) {
	err := fmt.Errorf("fakeip: cannot allocate %s for %q", family, domain)
	f.traceResult(ctx, "allocation_failed", netip.Addr{}, netip.Addr{}, err)
	netapi.DNSTraceFromContext(ctx).SetSource(netapi.DNSResolutionFakeIP)
}

func (f *FakeDNS) existAnswer(msg *dns.Msg, t uint16) bool {
	for _, answer := range msg.Answer {
		if dns.RRToType(answer) == t {
			return true
		}
	}
	return false
}

// LeaseDomainFromIP prevents pool eviction while a recovered destination is in use.
func (f *FakeDNS) LeaseDomainFromIP(ip netip.Addr) (string, func(), bool) {
	ip = ip.Unmap()
	if ip.Is6() {
		return f.ipv6.LeaseDomainFromIP(ip)
	}
	return f.ipv4.LeaseDomainFromIP(ip)
}

func (f *FakeDNS) GetDomainFromIP(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if ip.Is6() {
		return f.ipv6.GetDomainFromIP(ip)
	} else {
		return f.ipv4.GetDomainFromIP(ip)
	}
}

// fromHexByte converts a single hexadecimal ASCII digit character into an
// integer from 0 to 15.  For all other characters it returns 0xff.
//
// TODO(e.burkov):  This should be covered with tests after adding HasSuffixFold
// into stringutil.
func fromHexByte(c byte) (n byte) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	default:
		return 0xff
	}
}

// ARPA reverse address domains.
const (
	arpaV4Suffix = ".in-addr.arpa."
	arpaV6Suffix = ".ip6.arpa."

	arpaV4MaxIPLen = len("000.000.000.000")
	arpaV6MaxIPLen = len("0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0")

	arpaV4SuffixLen = len(arpaV4Suffix)
	arpaV6SuffixLen = len(arpaV6Suffix)
)

func RetrieveIPFromPtr(name string) (net.IP, error) {
	if len(name) == arpaV6MaxIPLen+arpaV6SuffixLen && strings.EqualFold(name[arpaV6MaxIPLen:], arpaV6Suffix) {
		var ip [16]byte
		for i := range arpaV6MaxIPLen {
			if i%2 == 1 {
				if name[i] != '.' {
					return nil, fmt.Errorf("invalid ipv6 ptr: %s", name)
				}
				continue
			}
			nibble := fromHexByte(name[i])
			if nibble == 0xff {
				return nil, fmt.Errorf("invalid ipv6 ptr: %s", name)
			}
			// The least significant nibble comes first.
			ip[15-i/4] |= nibble << (i % 4 * 2)
		}
		return ip[:], nil
	}

	if len(name) < arpaV4SuffixLen || !strings.EqualFold(name[len(name)-arpaV4SuffixLen:], arpaV4Suffix) {
		return nil, fmt.Errorf("retrieve ip from ptr failed: %s", name)
	}

	v4name := name[:len(name)-arpaV4SuffixLen]

	ipv4 := make([]byte, 0, 4)
	for v := range strings.SplitSeq(v4name, ".") {
		if len(ipv4) == 4 {
			return nil, fmt.Errorf("invalid ipv4 ptr: %s", name)
		}

		z, err := strconv.ParseUint(v, 10, 8)
		if err != nil {
			return nil, fmt.Errorf("parse to ip failed: %w, name: %s", err, name)
		}
		ipv4 = append(ipv4, byte(z))
	}

	if len(ipv4) != 4 {
		return nil, fmt.Errorf("invalid ipv4 ptr: %s", name)
	}

	ipv4[0], ipv4[1], ipv4[2], ipv4[3] = ipv4[3], ipv4[2], ipv4[1], ipv4[0]

	return ipv4, nil
}

func (f *FakeDNS) LookupPtr(ip net.IP) (string, error) {
	ipAddr, _ := netip.AddrFromSlice(ip)
	ipAddr = ipAddr.Unmap()

	f.poolMu.RLock()
	defer f.poolMu.RUnlock()
	var r string
	var ok bool
	if ipAddr.Is6() {
		r, ok = f.ipv6.GetDomainFromIP(ipAddr)
	} else {
		r, ok = f.ipv4.GetDomainFromIP(ipAddr)
	}
	if ok {
		return r, nil
	}

	return r, fmt.Errorf("ptr not found")
}

// rewriteHTTPSHints changes only ServiceMode records. Never insert parameters
// into AliasMode (SvcPriority 0), never duplicate hint keys, and never mutate a
// response shared with the upstream DNS cache. Preserve unrelated SvcParams
// such as ALPN, ECH, port and mandatory. A changed RRset cannot retain its
// upstream DNSSEC signatures or an authenticated-data assertion.
//
// Real addresses in the additional section would let clients bypass FakeIP, so
// they are always removed.
func rewriteHTTPSHints(msg *dns.Msg, origin string, ipv4, ipv6 netip.Addr) {
	msg.Extra = discardAddresses(msg.Extra)
	originNames := httpsOriginNames(msg.Answer, origin)
	answer := make([]dns.RR, 0, len(msg.Answer))
	changed := false
	for _, rr := range msg.Answer {
		https, ok := rr.(*dns.HTTPS)
		if !ok || https.Priority == 0 {
			answer = append(answer, rr)
			continue
		}
		copyRR := *https
		copyRR.Value = make([]svcb.Pair, 0, len(https.Value)+2)
		// IP hints describe TargetName, not necessarily the queried origin.
		// For alternate targets, remove real hints and let clients resolve the
		// target's A/AAAA via FakeDNS rather than giving them an origin FakeIP.
		sameTarget := originNames[httpsTarget(https)]
		write4, write6 := sameTarget && ipv4.Is4(), sameTarget && ipv6.Is6()
		var requires4, requires6 bool
		for _, value := range https.Value {
			key := svcbPairKey(value)
			if mandatory, ok := value.(*svcb.MANDATORY); ok {
				for _, required := range mandatory.Key {
					requires4 = requires4 || required == svcb.KeyIPv4Hint
					requires6 = requires6 || required == svcb.KeyIPv6Hint
				}
			}
			if key != svcb.KeyIPv4Hint && key != svcb.KeyIPv6Hint {
				copyRR.Value = append(copyRR.Value, value)
			}
		}
		if (requires4 && !write4) || (requires6 && !write6) {
			// Keeping this record would violate the mandatory key list.
			changed = true
			continue
		}
		if write4 {
			copyRR.Value = append(copyRR.Value, &svcb.IPV4HINT{Hint: []netip.Addr{ipv4}})
		}
		if write6 {
			copyRR.Value = append(copyRR.Value, &svcb.IPV6HINT{Hint: []netip.Addr{ipv6}})
		}
		slices.SortFunc(copyRR.Value, func(a, b svcb.Pair) int {
			return cmp.Compare(svcbPairKey(a), svcbPairKey(b))
		})
		answer = append(answer, &copyRR)
		changed = true
	}
	if !changed {
		return
	}
	msg.AuthenticatedData = false
	msg.Answer = discardHTTPSSignatures(answer)
	msg.Ns = discardHTTPSSignatures(msg.Ns)
	msg.Extra = discardHTTPSSignatures(msg.Extra)
}

// httpsOriginNames returns the names that share the origin's addresses.
func httpsOriginNames(answer []dns.RR, origin string) map[string]bool {
	// A CNAME changes the owner's name without changing its A/AAAA result.
	// HTTPS AliasMode redirects service discovery independently of A/AAAA and
	// must not make its target eligible for the queried origin's FakeIP.
	cnames := make(map[string]string)
	for _, rr := range answer {
		if cname, ok := rr.(*dns.CNAME); ok {
			cnames[strings.ToLower(cname.Hdr.Name)] = strings.ToLower(cname.Target)
		}
	}
	names := make(map[string]bool)
	for name := strings.ToLower(origin); name != "" && !names[name]; name = cnames[name] {
		names[name] = true
	}
	return names
}

// httpsTarget returns the lowercase name whose addresses serve the record.
func httpsTarget(rr *dns.HTTPS) string {
	if rr.Target == "." {
		return strings.ToLower(rr.Hdr.Name)
	}
	return strings.ToLower(rr.Target)
}

// httpsServiceRecords reports whether answer has ServiceMode records, and
// whether any of them is served from the origin's own addresses.
func httpsServiceRecords(answer []dns.RR, origin string) (hasService, sameTarget bool) {
	var names map[string]bool
	for _, rr := range answer {
		https, ok := rr.(*dns.HTTPS)
		if !ok || https.Priority == 0 {
			continue
		}
		if names == nil {
			names = httpsOriginNames(answer, origin)
		}
		hasService = true
		if names[httpsTarget(https)] {
			return true, true
		}
	}
	return hasService, false
}

// discardAddresses removes A and AAAA records and their signatures. It returns
// rrs itself when there are none, and never modifies it.
func discardAddresses(rrs []dns.RR) []dns.RR {
	isAddress := func(rr dns.RR) bool {
		switch rr := rr.(type) {
		case *dns.A, *dns.AAAA:
			return true
		case *dns.RRSIG:
			return rr.TypeCovered == dns.TypeA || rr.TypeCovered == dns.TypeAAAA
		}
		return false
	}
	if !slices.ContainsFunc(rrs, isAddress) {
		return rrs
	}
	return slices.DeleteFunc(slices.Clone(rrs), isAddress)
}

func svcbPairKey(p svcb.Pair) uint16 {
	switch p := p.(type) {
	case *svcb.MANDATORY:
		return svcb.KeyMandatory
	case *svcb.ALPN:
		return svcb.KeyAlpn
	case *svcb.NODEFAULTALPN:
		return svcb.KeyNoDefaultALPN
	case *svcb.PORT:
		return svcb.KeyPort
	case *svcb.IPV4HINT:
		return svcb.KeyIPv4Hint
	case *svcb.ECHCONFIG:
		return svcb.KeyEchConfig
	case *svcb.IPV6HINT:
		return svcb.KeyIPv6Hint
	case *svcb.DOHPATH:
		return svcb.KeyDohPath
	case *svcb.OHTTP:
		return svcb.KeyOhttp
	case *svcb.LOCAL:
		return p.KeyCode
	}
	if x, ok := p.(svcb.Typer); ok {
		return x.Type()
	}
	return svcb.KeyReserved
}

func discardHTTPSSignatures(rrs []dns.RR) []dns.RR {
	var filtered []dns.RR
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeHTTPS {
			if filtered == nil {
				filtered = make([]dns.RR, 0, len(rrs))
				// Keep entries preceding the first removed signature.
				for _, prev := range rrs {
					if prev == rr {
						break
					}
					filtered = append(filtered, prev)
				}
			}
			continue
		}
		if filtered != nil {
			filtered = append(filtered, rr)
		}
	}
	if filtered != nil {
		return filtered
	}
	return rrs
}
