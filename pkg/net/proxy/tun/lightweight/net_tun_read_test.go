package lightweight

import (
	"bytes"
	"errors"
	"testing"

	"github.com/tailscale/wireguard-go/tun"
)

var _ tun.Device = (*NetTun)(nil)

func TestNetTunReadSlab(t *testing.T) {
	link := newPacketLink()
	defer link.Close()
	reader := &NetTun{link: link}
	payload := []byte("virtual device packet")
	go func() { _ = link.WritePacket(payload) }()
	slab := bytes.Repeat([]byte{0xaa}, len(payload)+2*tun.ReadPacketSpacing)
	packets := make([]tun.ReadPacket, 1)
	n, err := reader.Read(slab, packets)
	if err != nil || n != 1 {
		t.Fatalf("Read() = %d, %v", n, err)
	}
	p := packets[0]
	if p.Offset != tun.ReadPacketSpacing || !bytes.Equal(slab[p.Offset:p.Offset+p.Size], payload) {
		t.Fatalf("packet=%+v slab=%x", p, slab)
	}
	if !bytes.Equal(slab[:p.Offset], bytes.Repeat([]byte{0xaa}, tun.ReadPacketSpacing)) ||
		!bytes.Equal(slab[p.Offset+p.Size:], bytes.Repeat([]byte{0xaa}, tun.ReadPacketSpacing)) {
		t.Fatal("reserved space overwritten")
	}
	if _, err := reader.Read(slab[:tun.ReadPacketSpacing], packets); !errors.Is(err, tun.ErrTooManySegments) {
		t.Fatalf("short slab: %v", err)
	}
}
