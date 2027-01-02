package ike

import (
	"errors"
	"net/netip"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/ikev2/esp"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/dataplane"
)

// Inbound drop sentinels. Like the esp package's, these are pre-built rather
// than formatted per packet: they are returned on the data path's hot reject
// route, where a flood of stray datagrams must create no garbage.
var (
	errDummyPacket = errors.New("ike: ESP dummy packet (next-header 59)")
	errBadInner    = errors.New("ike: inner packet does not match its declared length")
)

// defaultRoute is every IPv4 destination: what a client's single tunnel to its
// server carries.
func defaultRoute() []netip.Prefix {
	return []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
}

// defaultRoute6 is every IPv6 destination, the v6 half of a full tunnel.
func defaultRoute6() []netip.Prefix {
	return []netip.Prefix{netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
}

// espTunnel adapts an established Child SA to dataplane.Tunnel.
type espTunnel struct {
	espSA  *esp.SA
	inSPI  uint32
	routes []netip.Prefix
}

func (t *espTunnel) InboundKey() uint32     { return t.inSPI }
func (t *espTunnel) Routes() []netip.Prefix { return t.routes }

// AppendEncapsulated protects an inner packet in tunnel mode. Its version sets
// the ESP next header, so one dual-stack Child SA carries both families.
func (t *espTunnel) AppendEncapsulated(dst, packet []byte) ([]byte, error) {
	nextHeader := byte(4)
	if len(packet) > 0 && packet[0]>>4 == 6 {
		nextHeader = 41
	}
	return t.espSA.AppendEncapsulated(dst, packet, nextHeader)
}

// Decapsulate opens an ESP packet back to the inner IP datagram, stripping any
// traffic-flow-confidentiality padding (RFC 4303 §2.7) the sender added.
//
// No ESP field delimits TFC padding — only the inner packet's own header does,
// which is exactly what lets a sender pad without the receiver having agreed to
// anything. So the trim happens here, where the next-header value is
// interpreted, rather than in the esp codec which only carries it.
func (t *espTunnel) Decapsulate(espPkt []byte) ([]byte, error) {
	inner, nextHeader, err := t.espSA.Decapsulate(espPkt)
	if err != nil {
		return nil, err
	}
	switch nextHeader {
	case 59: // NoNextHeader: a pure filler packet, with nothing inside at all.
		return nil, errDummyPacket
	case 4, 41: // Tunnel mode, either family.
		if inner = dataplane.TrimToIP(inner); inner == nil {
			return nil, errBadInner
		}
	}
	return inner, nil
}
