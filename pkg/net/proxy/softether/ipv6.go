package softether

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/ethernet"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/softether/internal/native"
)

// parseNeighbor returns a neighbor message and the station that sent it.
func parseNeighbor(frame []byte) (n ethernet.Neighbor, from ethernet.MAC, ok bool) {
	if len(frame) < ethernet.HeaderSize || etherType(frame) != ethernet.TypeIPv6 {
		return n, from, false
	}
	n, ok = ethernet.ParseNeighbor(frame[ethernet.HeaderSize:])
	return n, ethernet.MAC(frame[6:12]), ok
}

func neighborFrame(dst ethernet.MAC, n ethernet.Neighbor) []byte {
	return ethernet.Frame(dst, n.Link, ethernet.TypeIPv6, n.Marshal())
}

func solicitFrame(mac ethernet.MAC, src, target netip.Addr) []byte {
	n := ethernet.Solicit(src, target, mac)
	return neighborFrame(ethernet.MulticastMAC(n.Dst), n)
}

func resolveIPv6Router(session *native.ClientSession, mac ethernet.MAC, local, router netip.Addr, timeout time.Duration) (ethernet.MAC, error) {
	if !local.Is6() || !router.Is6() {
		return ethernet.MAC{}, errors.New("softether: missing IPv6 router/address")
	}
	if err := session.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return ethernet.MAC{}, err
	}
	defer func() { _ = session.SetReadDeadline(time.Time{}) }()
	if err := session.WriteFrame(solicitFrame(mac, local, router)); err != nil {
		return ethernet.MAC{}, err
	}
	for {
		frame, err := session.ReadFrame()
		if err != nil {
			return ethernet.MAC{}, fmt.Errorf("softether: IPv6 router neighbor discovery: %w", err)
		}
		n, from, ok := parseNeighbor(frame)
		if !ok {
			continue
		}
		if n.Type == ethernet.NeighborAdvertisement && n.Target == router && n.Src == router && from.IsUnicast() {
			return from, nil
		}
		if n.Type == ethernet.NeighborSolicitation && n.Target == local {
			_ = session.WriteFrame(neighborFrame(n.Advertise(mac, from)))
		}
	}
}
