//go:build (((linux && !android) || darwin) && (amd64 || arm64)) || (windows && amd64) || (android && arm64 && cgo)

package zerotier

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/ethernet"
	zt "github.com/yuhaiin/zerotier-go"
)

const broadcast = 0xffffffffffff

// etherBridge adapts raw IP packets to authenticated ZeroTier Ethernet frames.
// It owns a bounded neighbor cache and performs ARP and IPv6 NDP in userspace.
// The native core cannot discover IP -> MAC mappings on the application's behalf.
type etherBridge struct {
	cfg    zt.NetworkConfig
	send   func(zt.Frame)
	inject func([]byte) error

	mu        sync.Mutex
	neighbors map[netip.Addr]uint64
	pending   map[netip.Addr][][]byte
	requested map[netip.Addr]time.Time
}

func newEtherBridge(cfg zt.NetworkConfig, send func(zt.Frame), inject func([]byte) error) *etherBridge {
	return &etherBridge{
		cfg: cfg, send: send, inject: inject,
		neighbors: make(map[netip.Addr]uint64), pending: make(map[netip.Addr][][]byte),
		requested: make(map[netip.Addr]time.Time),
	}
}

func (b *etherBridge) emit(mac uint64, etherType uint16, data []byte) {
	b.send(zt.Frame{
		NetworkID: b.cfg.ID, SourceMAC: b.cfg.MAC,
		DestinationMAC: mac, EtherType: etherType, Data: data,
	})
}

func (b *etherBridge) local(ip netip.Addr) bool {
	for _, p := range b.cfg.Addresses {
		if p.Addr() == ip {
			return true
		}
	}
	return false
}

func (b *etherBridge) source(ip netip.Addr) netip.Addr {
	for _, p := range b.cfg.Addresses {
		if p.Addr().Is4() == ip.Is4() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

func (b *etherBridge) nextHop(dest netip.Addr) netip.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	best := -1
	next := dest
	for _, route := range b.cfg.Routes {
		if route.Target.Contains(dest) && route.Target.Bits() > best && route.Via.IsValid() && !route.Via.IsUnspecified() {
			next, best = route.Via, route.Target.Bits()
		}
	}
	return next
}

func (b *etherBridge) ipv4Broadcast(dest netip.Addr) bool {
	if !dest.Is4() {
		return false
	}
	destination := binary.BigEndian.Uint32(dest.AsSlice())
	for _, prefix := range b.cfg.Addresses {
		if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() >= 31 {
			continue
		}
		network := binary.BigEndian.Uint32(prefix.Masked().Addr().AsSlice())
		hostMask := ^uint32(0) >> prefix.Bits()
		if destination == network|hostMask {
			return true
		}
	}
	return false
}

// updateRoutes changes managed routes without disconnecting existing TCP/UDP sessions.
func (b *etherBridge) updateRoutes(routes []zt.Route) {
	b.mu.Lock()
	b.cfg.Routes = append([]zt.Route(nil), routes...)
	b.mu.Unlock()
}

func (b *etherBridge) outgoing(data []byte) {
	if len(data) < 1 {
		return
	}
	var dest netip.Addr
	var etherType uint16
	switch data[0] >> 4 {
	case 4:
		if len(data) < 20 || int(data[0]&15)*4 > len(data) {
			return
		}
		dest = netip.AddrFrom4([4]byte(data[16:20]))
		etherType = ethernet.TypeIPv4
	case 6:
		if len(data) < 40 {
			return
		}
		dest = netip.AddrFrom16([16]byte(data[24:40]))
		etherType = ethernet.TypeIPv6
	default:
		return
	}
	if dest.IsMulticast() {
		b.emit(fromMAC(ethernet.MulticastMAC(dest)), etherType, append([]byte(nil), data...))
		return
	}
	if dest.Is4() && (dest == netip.MustParseAddr("255.255.255.255") || b.ipv4Broadcast(dest)) {
		b.emit(broadcast, etherType, append([]byte(nil), data...))
		return
	}
	next := b.nextHop(dest)
	b.mu.Lock()
	mac := b.neighbors[next]
	if mac != 0 {
		b.mu.Unlock()
		b.emit(mac, etherType, append([]byte(nil), data...))
		return
	}
	// Never allow an unresponsive peer or a hostile IP to grow memory forever.
	if _, exists := b.pending[next]; exists || len(b.pending) < 128 {
		if len(b.pending[next]) < 8 {
			b.pending[next] = append(b.pending[next], append([]byte(nil), data...))
		}
	} else {
		b.mu.Unlock()
		return // Do not grow the retry bookkeeping after the pending table is full.
	}
	last := b.requested[next]
	request := time.Since(last) >= time.Second
	if request {
		b.requested[next] = time.Now()
	}
	b.mu.Unlock()
	if request {
		b.solicit(next)
	}
}

func (b *etherBridge) learn(ip netip.Addr, mac uint64) {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || mac == 0 || mac == broadcast || mac == b.cfg.MAC {
		return
	}
	b.mu.Lock()
	if len(b.neighbors) > 2048 {
		clear(b.neighbors)
	}
	b.neighbors[ip] = mac
	buffered := b.pending[ip]
	delete(b.pending, ip)
	delete(b.requested, ip)
	b.mu.Unlock()
	for _, p := range buffered {
		if len(p) == 0 {
			continue
		}
		switch p[0] >> 4 {
		case 4:
			b.emit(mac, ethernet.TypeIPv4, p)
		case 6:
			b.emit(mac, ethernet.TypeIPv6, p)
		}
	}
}

func (b *etherBridge) incoming(f zt.Frame) {
	if f.NetworkID != b.cfg.ID || f.SourceMAC == 0 || f.SourceMAC == b.cfg.MAC {
		return
	}
	switch f.EtherType {
	case ethernet.TypeARP:
		b.handleARP(f)
	case ethernet.TypeIPv4:
		if len(f.Data) < 20 || f.Data[0]>>4 != 4 {
			return
		}
		b.learn(netip.AddrFrom4([4]byte(f.Data[12:16])), f.SourceMAC)
		_ = b.inject(f.Data)
	case ethernet.TypeIPv6:
		if len(f.Data) < 40 || f.Data[0]>>4 != 6 {
			return
		}
		b.learn(netip.AddrFrom16([16]byte(f.Data[8:24])), f.SourceMAC)
		if ethernet.IsNeighbor(f.Data) {
			b.handleNDP(f)
			return
		}
		_ = b.inject(f.Data)
	}
}

// ZeroTier passes MAC addresses as integers.
func toMAC(mac uint64) ethernet.MAC {
	return ethernet.MAC{byte(mac >> 40), byte(mac >> 32), byte(mac >> 24), byte(mac >> 16), byte(mac >> 8), byte(mac)}
}

func fromMAC(mac ethernet.MAC) uint64 {
	return uint64(mac[0])<<40 | uint64(mac[1])<<32 | uint64(mac[2])<<24 | uint64(mac[3])<<16 | uint64(mac[4])<<8 | uint64(mac[5])
}

func solicitedMAC(ip netip.Addr) uint64 {
	return fromMAC(ethernet.MulticastMAC(ethernet.SolicitedNode(ip)))
}

func (b *etherBridge) solicit(target netip.Addr) {
	src := b.source(target)
	if !src.IsValid() {
		return
	}
	mac := toMAC(b.cfg.MAC)
	if target.Is4() {
		request := ethernet.ARP{Op: ethernet.ARPRequest, SenderMAC: mac, Sender: src, Target: target}
		b.emit(broadcast, ethernet.TypeARP, request.Marshal())
		return
	}
	b.emit(solicitedMAC(target), ethernet.TypeIPv6, ethernet.Solicit(src, target, mac).Marshal())
}

func (b *etherBridge) handleARP(f zt.Frame) {
	arp, ok := ethernet.ParseARP(f.Data)
	// ZeroTier's authenticated sender MAC must match the ARP payload.
	if !ok || arp.Op != ethernet.ARPRequest && arp.Op != ethernet.ARPReply || fromMAC(arp.SenderMAC) != f.SourceMAC {
		return
	}
	b.learn(arp.Sender, f.SourceMAC)
	if arp.Op == ethernet.ARPRequest && b.local(arp.Target) {
		b.emit(f.SourceMAC, ethernet.TypeARP, arp.Reply(toMAC(b.cfg.MAC)).Marshal())
	}
}

// handleNDP handles neighbor discovery locally; the TCP/IP stack only sees IP.
func (b *etherBridge) handleNDP(f zt.Frame) {
	message, ok := ethernet.ParseNeighbor(f.Data)
	switch {
	case !ok:
	case message.Type == ethernet.NeighborAdvertisement:
		b.learn(message.Target, f.SourceMAC)
	case b.local(message.Target):
		dst, reply := message.Advertise(toMAC(b.cfg.MAC), toMAC(f.SourceMAC))
		b.emit(fromMAC(dst), ethernet.TypeIPv6, reply.Marshal())
	}
}
