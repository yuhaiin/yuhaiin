package ethernet

import (
	"encoding/binary"
	"net/netip"
)

const (
	NeighborSolicitation  = 135
	NeighborAdvertisement = 136

	// Advertisement flags.
	Solicited = 0x40
	Override  = 0x20

	icmpv6     = 58
	ipv6Header = 40
)

var allNodes = netip.MustParseAddr("ff02::1")

// Neighbor is an IPv6 neighbor solicitation or advertisement.
type Neighbor struct {
	Type     byte
	Flags    byte
	Src, Dst netip.Addr
	Target   netip.Addr
	// Link is the link-layer address option, or zero without one.
	Link MAC
}

// Solicit asks for the link-layer address of target.
func Solicit(src, target netip.Addr, mac MAC) Neighbor {
	return Neighbor{Type: NeighborSolicitation, Src: src, Dst: SolicitedNode(target), Target: target, Link: mac}
}

// Advertise answers a solicitation from peer for an address owned by mac and
// returns the station to send it to. Duplicate address detection has no source
// address, so it is answered to all nodes.
func (n Neighbor) Advertise(mac, peer MAC) (MAC, Neighbor) {
	reply := Neighbor{Type: NeighborAdvertisement, Flags: Solicited | Override, Src: n.Target, Dst: n.Src, Target: n.Target, Link: mac}
	if n.Src.IsUnspecified() {
		reply.Flags, reply.Dst = Override, allNodes
		return MulticastMAC(allNodes), reply
	}
	return peer, reply
}

// Marshal returns the complete IPv6 packet.
func (n Neighbor) Marshal() []byte {
	b := make([]byte, ipv6Header+32)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], 32)
	b[6], b[7] = icmpv6, 255
	src, dst, target := n.Src.As16(), n.Dst.As16(), n.Target.As16()
	copy(b[8:], src[:])
	copy(b[24:], dst[:])
	msg := b[ipv6Header:]
	msg[0], msg[4] = n.Type, n.Flags
	copy(msg[8:], target[:])
	msg[24], msg[25] = linkOption(n.Type), 1
	copy(msg[26:], n.Link[:])
	binary.BigEndian.PutUint16(msg[2:], icmpv6Checksum(n.Src, n.Dst, msg))
	return b
}

// linkOption is the option that carries the link-layer address of the sender.
func linkOption(typ byte) byte {
	if typ == NeighborSolicitation {
		return 1
	}
	return 2
}

// IsNeighbor reports whether an IPv6 packet carries a neighbor message. Even
// invalid ones must not reach the IP stack behind the tunnel.
func IsNeighbor(packet []byte) bool {
	return len(packet) > ipv6Header && packet[0]>>4 == 6 && packet[6] == icmpv6 &&
		(packet[ipv6Header] == NeighborSolicitation || packet[ipv6Header] == NeighborAdvertisement)
}

// ParseNeighbor applies the checks that RFC 4861 requires before a neighbor
// message may be used.
func ParseNeighbor(packet []byte) (Neighbor, bool) {
	if !IsNeighbor(packet) || packet[7] != 255 {
		return Neighbor{}, false
	}
	size := int(binary.BigEndian.Uint16(packet[4:]))
	if size < 24 || size > len(packet)-ipv6Header {
		return Neighbor{}, false
	}
	msg := packet[ipv6Header : ipv6Header+size]
	n := Neighbor{
		Type: msg[0], Flags: msg[4],
		Src: netip.AddrFrom16([16]byte(packet[8:24])), Dst: netip.AddrFrom16([16]byte(packet[24:40])),
		Target: netip.AddrFrom16([16]byte(msg[8:24])),
	}
	if msg[1] != 0 || n.Target.IsMulticast() || n.Target.IsUnspecified() || n.Src.IsMulticast() || icmpv6Checksum(n.Src, n.Dst, msg) != 0 {
		return Neighbor{}, false
	}
	hasLink := false
	for opts := msg[24:]; len(opts) > 0; {
		if len(opts) < 2 || opts[1] == 0 || int(opts[1])*8 > len(opts) {
			return Neighbor{}, false
		}
		size := int(opts[1]) * 8
		if opts[0] == linkOption(n.Type) {
			if size != 8 {
				return Neighbor{}, false
			}
			n.Link, hasLink = MAC(opts[2:8]), true
		}
		opts = opts[size:]
	}
	if n.Type == NeighborAdvertisement {
		return n, !n.Src.IsUnspecified() && (n.Flags&Solicited == 0 || !n.Dst.IsMulticast())
	}
	return n, !n.Src.IsUnspecified() || !hasLink
}
