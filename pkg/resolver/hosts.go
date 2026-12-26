package resolver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/dns/fakeip"
	dnssystem "github.com/Asutorufa/yuhaiin/pkg/net/dns/system"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/utils/system"
)

type Hosts struct {
	dialer   netapi.Proxy
	resolver netapi.Resolver
	store    *hostsStore
	mu       sync.RWMutex
}

func NewHosts(dialer netapi.Proxy, resolver netapi.Resolver) *Hosts {
	return &Hosts{
		dialer:   dialer,
		resolver: resolver,
		store:    newHostsStore(),
	}
}

func (h *Hosts) Apply(hosts map[string]string) {
	store := newHostsStore()

	for k, v := range hosts {
		if k == "" || v == "" {
			continue
		}

		addr, err := netapi.ParseAddress("", k)
		if err != nil {
			continue
		}

		taddr, err := netapi.ParseAddress("", v)
		if err != nil {
			continue
		}

		store.add(addr, taddr)
	}

	h.mu.Lock()
	h.store = store
	h.mu.Unlock()
	dnssystem.RefreshCache()
}

func (h *Hosts) Dispatch(ctx context.Context, addr netapi.Address) (netapi.Address, error) {
	haddr := h.dispatchAddr(ctx, addr)
	return h.dialer.Dispatch(ctx, haddr)
}

// RecoverDestination applies the existing hosts mapping before HTTP selection.
func (h *Hosts) RecoverDestination(ctx context.Context, addr netapi.Address) netapi.Address {
	return h.dispatchAddr(ctx, addr)
}

func (h *Hosts) Conn(ctx context.Context, addr netapi.Address) (net.Conn, error) {
	return h.dialer.Conn(ctx, h.dispatchAddr(ctx, addr))
}

func (h *Hosts) PacketConn(ctx context.Context, addr netapi.Address) (net.PacketConn, error) {
	return h.dialer.PacketConn(ctx, h.dispatchAddr(ctx, addr))
}

func (h *Hosts) Ping(ctx context.Context, addr netapi.Address) (uint64, error) {
	return h.dialer.Ping(ctx, h.dispatchAddr(ctx, addr))
}

func (h *Hosts) setHosts(ctx context.Context, pre netapi.Address) {
	netapi.GetContext(ctx).SetHosts(pre)
}

func (h *Hosts) dispatchAddr(ctx context.Context, addr netapi.Address) netapi.Address {
	h.mu.RLock()
	x, ok := h.store.lookup(addr)
	h.mu.RUnlock()
	if ok {
		h.setHosts(ctx, addr)
		return x
	}

	if addr.IsFqdn() {
		// try system hosts
		ips, _ := system.LookupStaticHost(addr.Hostname())
		if len(ips) > 0 {
			h.setHosts(ctx, addr)
			return netapi.ParseNetipAddr(addr.Network(), ips[0], addr.Port())
		}
	}

	return addr
}

func (h *Hosts) LookupIP(ctx context.Context, domain string, opts ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	addr, err := netapi.ParseAddressPort("", domain, 0)
	if err != nil {
		return nil, err
	}

	addr = h.dispatchAddr(ctx, addr)
	if !addr.IsFqdn() {
		ip := addr.(netapi.IPAddress).AddrPort().Addr()
		if ip.Is4() {
			return &netapi.IPs{A: []net.IP{ip.AsSlice()}}, nil
		}

		return &netapi.IPs{AAAA: []net.IP{ip.AsSlice()}}, nil
	}

	return h.resolver.LookupIP(ctx, addr.Hostname(), opts...)
}

func (h *Hosts) newDnsMsg(req netapi.DNSQuestion) *dns.Msg {
	req.Qclass = dns.ClassINET
	msg := netapi.NewDNSMsg(req)
	msg.RecursionDesired = false
	msg.RecursionAvailable = false
	return msg
}

func (h *Hosts) Raw(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return h.raw(ctx, req, netapi.RawDNS)
}

func (h *Hosts) RawCached(ctx context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	return h.raw(ctx, req, netapi.CachedDNS)
}

func (h *Hosts) raw(ctx context.Context, req netapi.DNSQuestion, lookup netapi.DNSLookupFunc) (*dns.Msg, error) {
	if req.Qtype == dns.TypePTR {
		ip, err := fakeip.RetrieveIPFromPtr(req.Name)
		if err != nil {
			return lookup(ctx, h.resolver, req)
		}

		ipaddr, _ := netip.AddrFromSlice(ip)

		h.mu.RLock()
		// Clone: the append below must not write into the store's backing array.
		ptrs := slices.Clone(h.store.lookupPtr(ipaddr))
		h.mu.RUnlock()
		domains := append(ptrs, system.LookupStaticAddr(ip)...)
		if len(domains) == 0 {
			return lookup(ctx, h.resolver, req)
		}

		msg := h.newDnsMsg(req)
		netapi.DNSTraceFromContext(ctx).SetSource(netapi.DNSResolutionHosts)

		for _, v := range domains {
			if v == "" {
				continue
			}

			v = system.AbsDomain(v)

			msg.Answer = append(msg.Answer, &dns.PTR{
				Hdr: dns.Header{
					Name:  req.Name,
					TTL:   600,
					Class: dns.ClassINET,
				},
				Ptr: v,
			})
		}

		return msg, nil
	}

	if req.Qtype != dns.TypeAAAA && req.Qtype != dns.TypeA {
		return lookup(ctx, h.resolver, req)
	}

	if req.Name == "" {
		return nil, errors.New("empty domain")
	}
	domain := strings.TrimSuffix(req.Name, ".")
	if domain == "" { // the root name can not have a hosts entry
		return lookup(ctx, h.resolver, req)
	}

	addr, err := netapi.ParseAddressPort("", domain, 0)
	if err != nil {
		return nil, err
	}

	if !addr.IsFqdn() {
		return lookup(ctx, h.resolver, req)
	}

	addr = h.dispatchAddr(ctx, addr)

	if addr.IsFqdn() {
		if rewritten := system.AbsDomain(addr.Hostname()); rewritten != req.Name {
			netapi.DNSTraceFromContext(ctx).SetHostsRewrite(rewritten)
			req.Name = rewritten
		}
		return lookup(ctx, h.resolver, req)
	}

	ip := addr.(netapi.IPAddress).AddrPort().Addr()
	trace := netapi.DNSTraceFromContext(ctx)

	if req.Qtype == dns.TypeAAAA {
		trace.SetSource(netapi.DNSResolutionHosts)
		msg := h.newDnsMsg(req)
		if ip.Unmap().Is4() {
			// NODATA: asking upstream would return the real AAAA records and
			// let dual-stack clients bypass the hosts entry.
			return msg, nil
		}
		msg.Answer = []dns.RR{
			&dns.AAAA{
				Hdr: dns.Header{
					Name:  req.Name,
					TTL:   600,
					Class: dns.ClassINET,
				},
				Addr: ip,
			},
		}
		return msg, nil
	}

	if !ip.Is4() {
		return lookup(ctx, h.resolver, req)
	}

	trace.SetSource(netapi.DNSResolutionHosts)
	msg := h.newDnsMsg(req)
	msg.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.Header{
				Name:  req.Name,
				TTL:   600,
				Class: dns.ClassINET,
			},
			Addr: ip,
		},
	}

	return msg, nil
}

func (h *Hosts) Close() error { return nil }

func (h *Hosts) Name() string { return "hosts" }

type hostsEntry struct {
	Address netapi.Address
	portMap map[uint16]netapi.Address
}

func (h *hostsEntry) Get(addr netapi.Address) (netapi.Address, bool) {
	if h.portMap != nil && addr.Port() != 0 {
		z, ok := h.portMap[uint16(addr.Port())]
		if ok {
			return z, true
		}
	}

	return h.Address, h.Address != nil
}

type hostsStore struct {
	Hosts   map[string]*hostsEntry
	IPHosts map[netip.Addr]*hostsEntry
	PtrMap  map[netip.Addr][]string
}

func newHostsStore() *hostsStore {
	return &hostsStore{
		Hosts:   make(map[string]*hostsEntry),
		IPHosts: make(map[netip.Addr]*hostsEntry),
		PtrMap:  make(map[netip.Addr][]string),
	}
}

func (h *hostsStore) getEntry(addr netapi.Address, create bool) (*hostsEntry, bool) {
	if addr.IsFqdn() {
		x, ok := h.Hosts[addr.Hostname()]
		if !ok && create {
			x = &hostsEntry{}
			ok = true
			h.Hosts[addr.Hostname()] = x
		}
		return x, ok
	}

	x, ok := h.IPHosts[addr.(netapi.IPAddress).AddrPort().Addr()]
	if !ok && create {
		x = &hostsEntry{}
		ok = true
		h.IPHosts[addr.(netapi.IPAddress).AddrPort().Addr()] = x
	}
	return x, ok
}

func (h *hostsStore) lookup(addr netapi.Address) (netapi.Address, bool) {
	v, ok := h.getEntry(addr, false)
	if !ok {
		return nil, false
	}
	t, ok := v.Get(addr)
	if !ok {
		return nil, false
	}

	port := addr.Port()
	if t.Port() != 0 {
		port = t.Port()
	}

	addr, err := netapi.ParseAddressPort(addr.Network(), t.Hostname(), port)
	if err != nil {
		return nil, false
	}

	return addr, true
}

func (h *hostsStore) add(addr, taddr netapi.Address) {
	entry, _ := h.getEntry(addr, true)

	if addr.Port() != 0 && taddr.Port() != 0 {
		if entry.portMap == nil {
			entry.portMap = map[uint16]netapi.Address{}
		}

		entry.portMap[uint16(addr.Port())] = taddr
		return
	}

	var err error
	entry.Address, err = netapi.ParseAddressPort("", taddr.Hostname(), 0)
	if err != nil {
		log.Warn("parse host target failed", "err", err, "hostname", taddr.Hostname())
		return
	}

	if !taddr.IsFqdn() && addr.IsFqdn() {
		taddrtmp := taddr.(netapi.IPAddress).AddrPort().Addr()
		h.PtrMap[taddrtmp] = append(h.PtrMap[taddrtmp], addr.Hostname())
	}
}

func (h *hostsStore) lookupPtr(addr netip.Addr) []string {
	return h.PtrMap[addr]
}
