package l2tp

import (
	"net/netip"

	"github.com/Asutorufa/yuhaiin/pkg/net/ethernet"
)

func (n *ethernetNetwork) solicit(ip netip.Addr) {
	src := n.source(ip)
	if !src.IsValid() {
		return
	}
	if ip.Is4() {
		request := ethernet.ARP{Op: ethernet.ARPRequest, SenderMAC: n.mac, Sender: src, Target: ip}
		n.queueFrame(ethernet.Broadcast, ethernet.TypeARP, request.Marshal())
		return
	}
	message := ethernet.Solicit(src, ip, n.mac)
	n.queueFrame(ethernet.MulticastMAC(message.Dst), ethernet.TypeIPv6, message.Marshal())
}

func (n *ethernetNetwork) handleARP(f []byte) {
	arp, ok := ethernet.ParseARP(f[ethernet.HeaderSize:])
	if !ok || arp.SenderMAC != ethernet.MAC(f[6:12]) || !arp.SenderMAC.IsUnicast() || !n.local(arp.Target) {
		return
	}
	switch arp.Op {
	case ethernet.ARPRequest:
		n.learn(arp.Sender, arp.SenderMAC)
		n.queueFrame(arp.SenderMAC, ethernet.TypeARP, arp.Reply(n.mac).Marshal())
	case ethernet.ARPReply:
		if arp.TargetMAC == n.mac {
			n.learn(arp.Sender, arp.SenderMAC)
		}
	}
}

// handleNDP consumes neighbor messages so they never enter the IP transport
// stack. A link-layer option must name the station that sent the frame.
func (n *ethernetNetwork) handleNDP(f []byte) bool {
	packet, from := f[ethernet.HeaderSize:], ethernet.MAC(f[6:12])
	if !ethernet.IsNeighbor(packet) {
		return false
	}
	message, ok := ethernet.ParseNeighbor(packet)
	if !ok || !from.IsUnicast() || message.Link != (ethernet.MAC{}) && message.Link != from {
		return true
	}
	switch message.Type {
	case ethernet.NeighborAdvertisement:
		if n.local(message.Dst) {
			n.learn(message.Target, from)
		}
	case ethernet.NeighborSolicitation:
		if n.local(message.Target) {
			n.learn(message.Src, from)
			dst, reply := message.Advertise(n.mac, from)
			n.queueFrame(dst, ethernet.TypeIPv6, reply.Marshal())
		}
	}
	return true
}
