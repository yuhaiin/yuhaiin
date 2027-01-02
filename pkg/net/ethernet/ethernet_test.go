package ethernet

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

var (
	macA = MAC{2, 4, 6, 8, 10, 12}
	macB = MAC{2, 1, 1, 1, 1, 1}
)

func TestARP(t *testing.T) {
	request := ARP{Op: ARPRequest, SenderMAC: macA, Sender: netip.MustParseAddr("192.0.2.1"), Target: netip.MustParseAddr("192.0.2.2")}
	got, ok := ParseARP(request.Marshal())
	if !ok || got != request {
		t.Fatalf("parsed %+v, %v", got, ok)
	}
	want := ARP{Op: ARPReply, SenderMAC: macB, Sender: request.Target, TargetMAC: macA, Target: request.Sender}
	if got := request.Reply(macB); got != want {
		t.Fatalf("reply %+v", got)
	}
	if _, ok := ParseARP(request.Marshal()[:27]); ok {
		t.Fatal("accepted truncated ARP")
	}
}

func TestNeighborDiscovery(t *testing.T) {
	a, b := netip.MustParseAddr("fd00::a"), netip.MustParseAddr("fd00::b")
	solicit := Solicit(a, b, macA)
	got, ok := ParseNeighbor(solicit.Marshal())
	if !ok || got != solicit || got.Dst != netip.MustParseAddr("ff02::1:ff00:b") {
		t.Fatalf("parsed %+v, %v", got, ok)
	}
	dst, reply := got.Advertise(macB, macA)
	if parsed, ok := ParseNeighbor(reply.Marshal()); !ok || parsed != reply || dst != macA || parsed.Dst != a || parsed.Link != macB {
		t.Fatalf("advertisement %+v to %v", parsed, dst)
	}

	probe := solicit
	probe.Src = netip.IPv6Unspecified()
	if _, ok := ParseNeighbor(probe.Marshal()); ok {
		t.Fatal("accepted address detection with a link-layer option")
	}
	probe.Link = MAC{}
	if _, ok := ParseNeighbor(probe.Marshal()); ok {
		t.Fatal("accepted address detection with an all-zero link-layer option")
	}
	dst, reply = probe.Advertise(macB, macA)
	if dst != (MAC{0x33, 0x33, 0, 0, 0, 1}) || reply.Dst != allNodes || reply.Flags != Override {
		t.Fatalf("address detection answered with %+v to %v", reply, dst)
	}

	for name, damage := range map[string]func([]byte) []byte{
		"truncated": func(p []byte) []byte { return p[:60] },
		"hop limit": func(p []byte) []byte { p[7] = 64; return p },
		"checksum":  func(p []byte) []byte { p[50] ^= 1; return p },
		"option": func(p []byte) []byte {
			p[65], p[42], p[43] = 0, 0, 0
			binary.BigEndian.PutUint16(p[42:], icmpv6Checksum(a, SolicitedNode(b), p[40:]))
			return p
		},
	} {
		packet := damage(solicit.Marshal())
		if _, ok := ParseNeighbor(packet); ok || !IsNeighbor(packet) {
			t.Errorf("%s: parsed or not recognised as a neighbor message", name)
		}
	}
}

func TestAddresses(t *testing.T) {
	if got := MulticastMAC(netip.MustParseAddr("239.255.1.2")); got != (MAC{1, 0, 0x5e, 127, 1, 2}) {
		t.Fatal(got)
	}
	if got := macA.LinkLocal(); got != netip.MustParseAddr("fe80::4:6ff:fe08:a0c") {
		t.Fatal(got)
	}
	if m := RandomMAC(); !m.IsUnicast() || Broadcast.IsUnicast() || (MAC{}).IsUnicast() {
		t.Fatal(m)
	}
}
