package dataplane

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"
)

type pipeDevice struct {
	in  chan []byte
	out [][]byte
}

func (d *pipeDevice) Read(p []byte) (int, error) {
	packet, ok := <-d.in
	if !ok {
		return 0, io.EOF
	}
	return copy(p, packet), nil
}

func (d *pipeDevice) Write(p []byte) (int, error) {
	d.out = append(d.out, bytes.Clone(p))
	return len(p), nil
}

type plainTunnel struct {
	spi    uint32
	routes []netip.Prefix
}

func (t *plainTunnel) InboundKey() uint32     { return t.spi }
func (t *plainTunnel) Routes() []netip.Prefix { return t.routes }
func (t *plainTunnel) AppendEncapsulated(dst, packet []byte) ([]byte, error) {
	return append(binary.BigEndian.AppendUint32(dst, t.spi), packet...), nil
}
func (t *plainTunnel) Decapsulate(packet []byte) ([]byte, error) { return packet[4:], nil }

func ipv4To(destination string) []byte {
	packet := make([]byte, 20)
	packet[0], packet[3] = 0x45, 20
	address := netip.MustParseAddr(destination).As4()
	copy(packet[16:], address[:])
	return packet
}

// A rekey adds the new association before it removes the old one.
func TestPumpKeepsRoutesAcrossRekey(t *testing.T) {
	device := &pipeDevice{in: make(chan []byte, 4)}
	var sent []uint32
	pump := NewPump(device, func(packet []byte) { sent = append(sent, binary.BigEndian.Uint32(packet)) })
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	old, fresh := &plainTunnel{1, all}, &plainTunnel{2, all}
	host := &plainTunnel{3, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}
	for _, tunnel := range []*plainTunnel{old, host, fresh} {
		pump.AddTunnel(tunnel)
	}
	inbound := func(spi uint32) []byte {
		packet, _ := (&plainTunnel{spi: spi}).AppendEncapsulated(nil, ipv4To("10.0.0.1"))
		return packet
	}
	pump.HandleInbound(inbound(1))
	pump.RemoveTunnel(old)
	pump.HandleInbound(inbound(1))
	pump.HandleInbound(inbound(2))
	if len(device.out) != 2 {
		t.Fatalf("delivered %d packets, want those before removal and of the new association", len(device.out))
	}

	device.in <- ipv4To("198.51.100.1")
	device.in <- ipv4To("192.0.2.1")
	device.in <- make([]byte, 40)
	pump.RemoveTunnel(old)
	close(device.in)
	pump.Run()
	if len(sent) != 2 || sent[0] != 2 || sent[1] != 3 {
		t.Fatal("packets took the wrong tunnels", sent)
	}
}
