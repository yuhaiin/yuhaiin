// Package dataplane moves inner IP packets between the packet stack and the
// encrypted tunnels of the datagram VPN protocols.
package dataplane

import (
	"encoding/binary"
	"io"
	"maps"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/Asutorufa/yuhaiin/pkg/log"
)

// Tunnel is the data path of one established security association.
type Tunnel interface {
	// InboundKey is the ESP SPI of the packets that belong to this tunnel.
	InboundKey() uint32
	// Routes are the inner destinations this tunnel carries.
	Routes() []netip.Prefix
	// AppendEncapsulated appends the protected form of an inner IP packet to dst.
	AppendEncapsulated(dst, packet []byte) ([]byte, error)
	// Decapsulate returns the inner IP packet. It may overwrite packet.
	Decapsulate(packet []byte) ([]byte, error)
}

// Pump moves packets between an inner packet device and a set of tunnels.
type Pump struct {
	device io.ReadWriter
	// send transmits one protected packet and must not retain it.
	send func([]byte)

	// tables is an immutable snapshot, so packets need no lock.
	tables atomic.Pointer[tables]
	mu     sync.Mutex // serializes writers

	closing atomic.Bool
}

type tables struct {
	bySPI  map[uint32]Tunnel
	routes routeTable
}

func NewPump(device io.ReadWriter, send func([]byte)) *Pump {
	p := &Pump{device: device, send: send}
	p.tables.Store(&tables{})
	return p
}

// AddTunnel registers a tunnel. Its routes replace equal routes of others.
func (p *Pump) AddTunnel(t Tunnel) {
	p.update(func(next *tables) {
		next.bySPI[t.InboundKey()] = t
		for _, route := range t.Routes() {
			next.routes.insert(route, t)
		}
	})
}

// RemoveTunnel unregisters a tunnel. A rekey installs the replacement first, so
// routes that another tunnel took over stay.
func (p *Pump) RemoveTunnel(t Tunnel) {
	p.update(func(next *tables) {
		if next.bySPI[t.InboundKey()] == t {
			delete(next.bySPI, t.InboundKey())
		}
		for _, route := range t.Routes() {
			next.routes.removeOwned(route, t)
		}
	})
}

func (p *Pump) update(change func(*tables)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	current := p.tables.Load()
	next := &tables{bySPI: make(map[uint32]Tunnel, len(current.bySPI)+1), routes: current.routes}
	maps.Copy(next.bySPI, current.bySPI)
	change(next)
	p.tables.Store(next)
}

// HandleInbound decrypts one ESP packet in place and delivers its inner packet.
func (p *Pump) HandleInbound(packet []byte) {
	if len(packet) < 4 {
		return
	}
	spi := binary.BigEndian.Uint32(packet)
	t := p.tables.Load().bySPI[spi]
	if t == nil {
		return
	}
	inner, err := t.Decapsulate(packet)
	if err != nil {
		log.Debug("vpn packet was not decrypted", "spi", spi, "err", err)
		return
	}
	if len(inner) == 0 {
		return
	}
	if _, err := p.device.Write(inner); err != nil && !p.closing.Load() {
		log.Debug("vpn packet was not delivered", "err", err)
	}
}

// Run sends the packets of the device until it is closed.
func (p *Pump) Run() {
	packet := make([]byte, 65535)
	// Most packets fit an MTU plus the protocol overhead. A larger one grows
	// the buffer once.
	out := make([]byte, 0, 2048)
	for {
		n, err := p.device.Read(packet)
		if err != nil {
			if !p.closing.Load() {
				log.Warn("vpn packet device failed", "err", err)
			}
			return
		}
		destination, ok := innerDestination(packet[:n])
		if !ok {
			continue
		}
		t := p.tables.Load().routes.lookup(destination)
		if t == nil {
			continue
		}
		encapsulated, err := t.AppendEncapsulated(out[:0], packet[:n])
		if err != nil {
			log.Debug("vpn packet was not encrypted", "err", err)
			continue
		}
		p.send(encapsulated)
		out = encapsulated
	}
}

// Close marks following device errors as expected.
func (p *Pump) Close() { p.closing.Store(true) }

func innerDestination(packet []byte) (netip.Addr, bool) {
	if len(packet) < 1 {
		return netip.Addr{}, false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(packet[16:20])), true
	case 6:
		if len(packet) < 40 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(packet[24:40])), true
	default:
		return netip.Addr{}, false
	}
}
