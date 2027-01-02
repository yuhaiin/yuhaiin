package wireguard

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/net/ipv6"
)

var (
	_ tun.Device = (*ChannelDevice)(nil)
)

func TestVirtualDeviceReadSlab(t *testing.T) {
	reader := NewChannelDevice(t.Context(), 1500)
	defer reader.Close()
	payload := []byte("virtual device packet")
	if err := reader.Outbound(payload); err != nil {
		t.Fatal(err)
	}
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

type receiveTestConn struct {
	net.PacketConn
	payload []byte
	addr    *net.UDPAddr
}

func (c *receiveTestConn) ReadFrom(b []byte) (int, net.Addr, error) {
	return copy(b, c.payload), c.addr, nil
}

// addrPortTestConn also has the methods that avoid *net.UDPAddr.
type addrPortTestConn struct {
	receiveTestConn
	sent []byte
	to   netip.AddrPort
}

func (c *addrPortTestConn) ReadFrom([]byte) (int, net.Addr, error) { panic("allocates an address") }
func (c *addrPortTestConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	return copy(b, c.payload), c.addr.AddrPort(), nil
}
func (c *addrPortTestConn) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	c.sent, c.to = append(c.sent[:0], b...), to
	return len(b), nil
}
func (c *receiveTestConn) LocalAddr() net.Addr { return c.addr }

func TestReceiveSlab(t *testing.T) {
	plain := receiveTestConn{payload: []byte{1, 2, 3, 4, 5, 6}, addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}}
	for _, pc := range []net.PacketConn{&plain, &addrPortTestConn{receiveTestConn: plain}} {
		receivers, _, err := (&ClientBind{conn: pc}).Open(0)
		if err != nil {
			t.Fatal(err)
		}
		slab := make([]byte, 1500)
		packets := make([]conn.ReceivedPacket, 1)
		n, err := receivers[0](slab, packets)
		if err != nil || n != 1 {
			t.Fatalf("receive() = %d, %v", n, err)
		}
		packet := packets[0]
		if !bytes.Equal(packet.Bytes(slab), []byte{1, 0, 0, 0, 5, 6}) || packet.Endpoint != Endpoint(plain.addr.AddrPort()) {
			t.Fatalf("packet=%+v payload=%x", packet, packet.Bytes(slab))
		}
	}
}

func TestClientBindAllocatesNoAddresses(t *testing.T) {
	pc := &addrPortTestConn{receiveTestConn: receiveTestConn{payload: make([]byte, 64), addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}}}
	bind := &ClientBind{conn: pc, reserved: []byte{7, 8, 9}}
	receivers, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	slab, packets := make([]byte, 1500), make([]conn.ReceivedPacket, 1)
	buffers := [][]byte{{0xff, 0xff, 1, 0, 0, 0, 5}}
	var endpoint conn.Endpoint = Endpoint(netip.MustParseAddrPort("192.0.2.1:51820"))
	if allocs := testing.AllocsPerRun(100, func() {
		if _, err := receivers[0](slab, packets); err != nil {
			t.Fatal(err)
		}
		if err := bind.Send(buffers, endpoint, 2); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Errorf("%v allocations per packet", allocs)
	}
	if !bytes.Equal(pc.sent, []byte{1, 7, 8, 9, 5}) || pc.to != netip.AddrPort(endpoint.(Endpoint)) {
		t.Fatalf("sent %x to %v", pc.sent, pc.to)
	}
}

type batchRecorder struct{ sent [][]byte }

func (r *batchRecorder) ReadBatch([]ipv6.Message, int) (int, error) { return 0, net.ErrClosed }
func (r *batchRecorder) WriteBatch(messages []ipv6.Message, _ int) (int, error) {
	r.sent = append(r.sent, messages[0].Buffers[0])
	return 1, nil
}

func TestWriteBatchSkipsOffsetAndSplits(t *testing.T) {
	recorder := &batchRecorder{}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	batch := NewIPv6Batch(2, pc)
	batch.conn = recorder
	var packets [][]byte
	for i := range byte(5) {
		packets = append(packets, []byte{0xff, i})
	}
	if err := batch.WriteBatch(packets, &net.UDPAddr{}, 1); err != nil {
		t.Fatal(err)
	}
	if got := bytes.Join(recorder.sent, nil); !bytes.Equal(got, []byte{0, 1, 2, 3, 4}) {
		t.Fatalf("sent %x", got)
	}
}
