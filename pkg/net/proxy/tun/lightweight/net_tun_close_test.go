package lightweight

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestNetTunCloseWithPacketInFlight(t *testing.T) {
	n := newTestNetTun(t)
	n.testSend(t, []byte("in flight"))
	var batch [1]*ownedBuffer
	if _, err := n.stack.takeOutput(batch[:]); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(outputBytes(batch[0]), []byte("in flight")) {
		t.Fatal("in-flight data changed during Close")
	}
	batch[0].release()
	if memory := n.stack.memory.Load(); memory != 0 {
		t.Fatalf("%d bytes still charged after Close", memory)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.InjectPacket([]byte{0x45}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("InjectPacket after Close: %v", err)
	}
}

func TestNetTunCloseWaitsForInject(t *testing.T) {
	n := newTestNetTun(t)
	n.stack.injectMu.RLock() // a packet in processing
	done := make(chan struct{})
	go func() { _ = n.Close(); close(done) }()
	<-n.stack.done
	select {
	case <-done:
		t.Fatal("Close released buffers while a packet was being processed")
	case <-time.After(10 * time.Millisecond):
	}
	n.stack.injectMu.RUnlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not finish")
	}
}

func TestNetTunCloseUnblocksRead(t *testing.T) {
	n, err := NewNetTun([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, 1400)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := n.ReadPacket(make([]byte, 1500)); done <- err }()
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("engine Read remained blocked after Close")
	}
}
