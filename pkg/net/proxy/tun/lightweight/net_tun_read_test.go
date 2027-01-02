package lightweight

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

var _ tun.Device = (*NetTun)(nil)

var netTunLocal, netTunRemote = netip.MustParseAddrPort("192.0.2.1:1000"), netip.MustParseAddrPort("192.0.2.2:2000")

func newTestNetTun(t testing.TB) *NetTun {
	t.Helper()
	n, err := NewNetTun([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, 1400)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func (n *NetTun) testSend(t testing.TB, payload []byte) {
	t.Helper()
	if _, err := n.stack.WriteUDP(netTunLocal, netTunRemote, payload); err != nil {
		t.Fatal(err)
	}
}

func TestNetTunReadSlab(t *testing.T) {
	n := newTestNetTun(t)
	payload := []byte("virtual device packet")
	n.testSend(t, payload)
	size := 28 + len(payload)
	slab := bytes.Repeat([]byte{0xaa}, size+2*tun.ReadPacketSpacing)
	packets := make([]tun.ReadPacket, 1)
	count, err := n.Read(slab, packets)
	if err != nil || count != 1 {
		t.Fatalf("Read() = %d, %v", count, err)
	}
	p := packets[0]
	if p.Offset != tun.ReadPacketSpacing || p.Size != size || !bytes.HasSuffix(slab[p.Offset:p.Offset+p.Size], payload) {
		t.Fatalf("packet=%+v slab=%x", p, slab)
	}
	if !bytes.Equal(slab[:p.Offset], bytes.Repeat([]byte{0xaa}, tun.ReadPacketSpacing)) ||
		!bytes.Equal(slab[p.Offset+p.Size:], bytes.Repeat([]byte{0xaa}, tun.ReadPacketSpacing)) {
		t.Fatal("reserved space overwritten")
	}
	if _, err := n.Read(slab[:tun.ReadPacketSpacing], packets); !errors.Is(err, tun.ErrTooManySegments) {
		t.Fatalf("short slab: %v", err)
	}
	n.testSend(t, payload)
	if _, err := n.Read(slab[:len(slab)-1], packets); !errors.Is(err, tun.ErrTooManySegments) {
		t.Fatalf("slab without tail space: %v", err)
	}
}

func TestNetTunReadsBatches(t *testing.T) {
	n := newTestNetTun(t)
	for i := range 100 {
		n.testSend(t, fmt.Appendf(nil, "packet %02d", i))
	}
	for _, size := range []int{131070, 3*(1400+tun.ReadPacketSpacing) + tun.ReadPacketSpacing} {
		slab, packets := make([]byte, size), make([]tun.ReadPacket, 128)
		count, err := n.Read(slab, packets)
		if err != nil || count < 2 || count > netTunBatchSize {
			t.Fatalf("Read() = %d, %v", count, err)
		}
		end := 0
		for _, p := range packets[:count] {
			if p.Offset < end+tun.ReadPacketSpacing || p.Offset+p.Size+tun.ReadPacketSpacing > size {
				t.Fatalf("packet %+v after %d in slab of %d", p, end, size)
			}
			if parsed, err := ParsePacket(slab[p.Offset : p.Offset+p.Size]); err != nil || parsed.ValidateTransport() != nil {
				t.Fatalf("packet %+v: %v", p, err)
			}
			end = p.Offset + p.Size
		}
	}
}

func TestNetTunReadPacketShortBuffer(t *testing.T) {
	n := newTestNetTun(t)
	for range 2 {
		n.testSend(t, []byte("payload"))
	}
	if _, err := n.ReadPacket(make([]byte, 1)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short read: %v", err)
	}
	buf := make([]byte, 1400)
	if size, err := n.ReadPacket(buf); err != nil || !bytes.HasSuffix(buf[:size], []byte("payload")) {
		t.Fatalf("next read: %q, %v", buf[:size], err)
	}
}

// Engines inject from one goroutine per peer, and may reuse the buffer at once.
func TestNetTunConcurrentInject(t *testing.T) {
	n := newTestNetTun(t)
	socket, err := n.stack.ListenUDP(netTunLocal)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	const peers, each = 8, 200
	var wg sync.WaitGroup
	for peer := range peers {
		wg.Go(func() {
			payload := bytes.Repeat([]byte{byte(peer)}, 100)
			frame := make([]byte, 8+len(payload))
			fillUDPPayload(frame, netTunRemote, netTunLocal, payload)
			packet, err := makeIP(netTunRemote.Addr(), netTunLocal.Addr(), 17, frame, 1)
			if err != nil {
				t.Error(err)
				return
			}
			reused := make([]byte, len(packet))
			for range each {
				copy(reused, packet)
				if err := n.InjectPacket(reused); err != nil {
					t.Error(err)
				}
				clear(reused)
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	_ = socket.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf, received := make([]byte, 200), 0
	for finished := false; !finished || received == 0; {
		select {
		case <-done:
			finished = true
		default:
		}
		size, err := socket.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if size != 100 || !bytes.Equal(buf[:size], bytes.Repeat(buf[:1], size)) {
			t.Fatalf("corrupt datagram %x", buf[:size])
		}
		received++
		if uint64(received)+n.stack.drops.Load() == peers*each {
			break
		}
	}
	wg.Wait()
	if got := n.stack.Stats().PacketsIn; got != peers*each {
		t.Fatalf("counted %d packets, want %d", got, peers*each)
	}
}
