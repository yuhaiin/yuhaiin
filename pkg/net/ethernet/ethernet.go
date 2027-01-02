// Package ethernet encodes and parses the Ethernet, ARP and IPv6 neighbor
// discovery messages of user-mode layer-2 tunnels. Callers own their neighbor
// tables and decide which messages to trust.
package ethernet

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
)

const (
	TypeIPv4 = 0x0800
	TypeARP  = 0x0806
	TypeIPv6 = 0x86dd

	HeaderSize = 14
)

type MAC [6]byte

var Broadcast = MAC{255, 255, 255, 255, 255, 255}

// RandomMAC returns a locally administered unicast address.
func RandomMAC() MAC {
	var m MAC
	_, _ = rand.Read(m[:])
	m[0] = (m[0] | 2) &^ 1
	return m
}

// IsUnicast reports whether m can be the address of one station.
func (m MAC) IsUnicast() bool { return m != MAC{} && m[0]&1 == 0 }

// LinkLocal returns the EUI-64 based IPv6 link-local address of m.
func (m MAC) LinkLocal() netip.Addr {
	return netip.AddrFrom16([16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]})
}

// MulticastMAC returns the group address that carries a multicast IP.
func MulticastMAC(ip netip.Addr) MAC {
	if ip.Is4() {
		a := ip.As4()
		return MAC{1, 0, 0x5e, a[1] & 127, a[2], a[3]}
	}
	a := ip.As16()
	return MAC{0x33, 0x33, a[12], a[13], a[14], a[15]}
}

// SolicitedNode returns the multicast address that neighbor solicitations for
// ip are sent to.
func SolicitedNode(ip netip.Addr) netip.Addr {
	a := ip.As16()
	return netip.AddrFrom16([16]byte{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a[13], a[14], a[15]})
}

func Frame(dst, src MAC, etherType uint16, payload []byte) []byte {
	b := make([]byte, HeaderSize+len(payload))
	copy(b[:6], dst[:])
	copy(b[6:12], src[:])
	binary.BigEndian.PutUint16(b[12:], etherType)
	copy(b[HeaderSize:], payload)
	return b
}

const (
	ARPRequest = 1
	ARPReply   = 2

	arpSize = 28
)

// ARP is an IPv4-over-Ethernet address resolution message.
type ARP struct {
	Op        uint16
	SenderMAC MAC
	Sender    netip.Addr
	TargetMAC MAC
	Target    netip.Addr
}

func (a ARP) Marshal() []byte {
	b := make([]byte, arpSize)
	binary.BigEndian.PutUint16(b, 1) // Ethernet
	binary.BigEndian.PutUint16(b[2:], TypeIPv4)
	b[4], b[5] = 6, 4
	binary.BigEndian.PutUint16(b[6:], a.Op)
	copy(b[8:], a.SenderMAC[:])
	sender, target := a.Sender.As4(), a.Target.As4()
	copy(b[14:], sender[:])
	copy(b[18:], a.TargetMAC[:])
	copy(b[24:], target[:])
	return b
}

// ParseARP parses the payload of a TypeARP frame.
func ParseARP(b []byte) (ARP, bool) {
	if len(b) < arpSize || binary.BigEndian.Uint16(b) != 1 || binary.BigEndian.Uint16(b[2:]) != TypeIPv4 || b[4] != 6 || b[5] != 4 {
		return ARP{}, false
	}
	return ARP{
		Op:        binary.BigEndian.Uint16(b[6:]),
		SenderMAC: MAC(b[8:14]), Sender: netip.AddrFrom4([4]byte(b[14:18])),
		TargetMAC: MAC(b[18:24]), Target: netip.AddrFrom4([4]byte(b[24:28])),
	}, true
}

// Reply answers a request for an address owned by mac.
func (a ARP) Reply(mac MAC) ARP {
	return ARP{Op: ARPReply, SenderMAC: mac, Sender: a.Target, TargetMAC: a.SenderMAC, Target: a.Sender}
}

// Checksum is the Internet checksum of RFC 1071.
func Checksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, b := range parts {
		for ; len(b) >= 2; b = b[2:] {
			sum += uint32(binary.BigEndian.Uint16(b))
		}
		if len(b) > 0 {
			sum += uint32(b[0]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// icmpv6Checksum covers the IPv6 pseudo header and the message. It is zero for
// a received message with a valid checksum.
func icmpv6Checksum(src, dst netip.Addr, msg []byte) uint16 {
	s, d := src.As16(), dst.As16()
	var tail [8]byte
	binary.BigEndian.PutUint32(tail[:], uint32(len(msg)))
	tail[7] = icmpv6
	return Checksum(s[:], d[:], tail[:], msg)
}
