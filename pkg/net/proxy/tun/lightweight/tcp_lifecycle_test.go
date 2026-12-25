package lightweight

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight/congestion"
)

type wireSegment struct {
	seq, ack uint32
	flags    byte
	size     int
}

// wireOutput returns every packet the stack has emitted once it is idle.
func wireOutput(t *testing.T, m *memoryIO) (out []wireSegment) {
	t.Helper()
	synctest.Wait()
	for {
		select {
		case b := <-m.rx:
			p, err := ParsePacket(b)
			if err != nil {
				t.Fatal(err)
			}
			tcp := p.Payload
			out = append(out, wireSegment{binary.BigEndian.Uint32(tcp[4:8]), binary.BigEndian.Uint32(tcp[8:12]), tcp[13], len(tcp) - int(tcp[12]>>4)*4})
		default:
			return out
		}
	}
}
func hasFlag(segments []wireSegment, flag byte) bool {
	for _, s := range segments {
		if s.flags&flag != 0 {
			return true
		}
	}
	return false
}
func sendWire(m *memoryIO, c *TCPConn, seq, ack uint32, flags byte, window uint16, data []byte) {
	_ = m.WritePacket(wireTCP(c.key.remote, c.key.local, seq, ack, flags, window, nil, data))
}

// closeActively drives a passiveWire connection with peer ISN 100 to TIME-WAIT.
func closeActively(t *testing.T, c *TCPConn, peer *memoryIO, seq uint32) {
	t.Helper()
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	wireOutput(t, peer)
	sendWire(peer, c, 101, seq+1, flagACK|flagFIN, 1000, nil)
	wireOutput(t, peer)
	if c.State() != TimeWait {
		t.Fatalf("state %s", c.State())
	}
}

func TestHalfCloseSurvivesActiveDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, c, peer, seq := passiveWire(t, 100, 10000)
		if err := c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 8)
		for i := range uint32(300) {
			sendWire(peer, c, 101+i, seq+1, flagACK, 10000, []byte("x"))
			if _, err := c.Read(buf); err != nil {
				t.Fatalf("after %ds: %v", i, err)
			}
			time.Sleep(time.Second)
			wireOutput(t, peer)
		}
		// A peer that never closes its side must not hold the flow forever.
		time.Sleep(teardownTimeout + time.Second)
		synctest.Wait()
		if c.State() != Closed {
			t.Fatalf("idle half-closed connection retained in %s", c.State())
		}
	})
}

func TestCloseDeliversSlowlyAcknowledgedData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size = 200000
		_, c, peer, seq := passiveWire(t, 100, 100)
		if _, err := c.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		una := seq
		for range 1000 {
			for _, s := range wireOutput(t, peer) {
				if s.flags&flagRST != 0 {
					t.Fatalf("reset after %d bytes", una-seq)
				}
				if end := s.seq + uint32(s.size); after(end, una) {
					una = end
				}
			}
			if una-seq == size {
				return
			}
			time.Sleep(time.Second)
			sendWire(peer, c, 101, una, flagACK, 100, nil)
		}
		t.Fatalf("only %d bytes delivered", una-seq)
	})
}

func TestCloseWithoutProgressIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c, peer, seq := passiveWire(t, 100, 0)
		if _, err := c.Write(make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		// The peer answers every zero-window probe but never opens its window.
		for range 130 {
			time.Sleep(time.Second)
			wireOutput(t, peer)
			sendWire(peer, c, 101, seq, flagACK, 0, nil)
		}
		synctest.Wait()
		if c.State() != Closed || s.Stats().Connections != 0 {
			t.Fatalf("orphan retained in %s", c.State())
		}
	})
}

func TestDataAfterCloseResetsPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c, peer, seq := passiveWire(t, 100, 10000)
		_ = c.Close()
		if !hasFlag(wireOutput(t, peer), flagFIN) {
			t.Fatal("missing FIN")
		}
		sendWire(peer, c, 101, seq+1, flagACK, 1000, make([]byte, 1000))
		if !hasFlag(wireOutput(t, peer), flagRST) || s.Stats().Connections != 0 {
			t.Fatal("data after close was accepted")
		}
	})
}

func TestTimeWaitAcceptsNewConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c, peer, seq := passiveWire(t, 100, 10000)
		closeActively(t, c, peer, seq)
		// Inside the old sequence space: challenged, then released by the RST.
		sendWire(peer, c, 50, 0, flagSYN, 1000, nil)
		out := wireOutput(t, peer)
		if len(out) != 1 || out[0].flags != flagACK || c.State() != TimeWait {
			t.Fatalf("old SYN: %+v in %s", out, c.State())
		}
		sendWire(peer, c, out[0].ack, 0, flagRST, 0, nil)
		sendWire(peer, c, 50, 0, flagSYN, 1000, nil)
		if out = wireOutput(t, peer); len(out) != 1 || out[0].flags != flagSYN|flagACK || out[0].ack != 51 {
			t.Fatalf("SYN after RST: %+v", out)
		}
		if s.Stats().Connections != 1 {
			t.Fatal("replaced flow still counted")
		}
	})
	synctest.Test(t, func(t *testing.T) {
		_, c, peer, seq := passiveWire(t, 100, 10000)
		closeActively(t, c, peer, seq)
		sendWire(peer, c, 5000000, 0, flagSYN, 1000, nil)
		out := wireOutput(t, peer)
		if len(out) != 1 || out[0].flags != flagSYN|flagACK || out[0].ack != 5000001 {
			t.Fatalf("new SYN: %+v", out)
		}
	})
}

func TestTimeWaitYieldsConnectionSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c, peer, seq := passiveConfigured(t, 100, 1000, Config{MaxConnections: 1}, false)
		other := netip.AddrPortFrom(c.key.remote.Addr(), 40001)
		syn := wireTCP(other, c.key.local, 1, 0, flagSYN, 1000, nil, nil)
		_ = peer.WritePacket(syn)
		if out := wireOutput(t, peer); len(out) != 0 || s.Stats().Drops == 0 {
			t.Fatalf("active connection evicted or refusal not counted: %+v", out)
		}
		closeActively(t, c, peer, seq)
		_ = peer.WritePacket(syn)
		if out := wireOutput(t, peer); len(out) != 1 || out[0].flags != flagSYN|flagACK {
			t.Fatalf("TIME-WAIT kept its slot: %+v", out)
		}
		if c.State() != Closed || s.Stats().Connections != 1 || s.timeWait.head != nil {
			t.Fatal("evicted connection not released")
		}
	})
}

func TestResetPreservesReceivedData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c, peer, seq := passiveWire(t, 100, 10000)
		sendWire(peer, c, 101, seq, flagACK, 1000, []byte("response"))
		sendWire(peer, c, 200, seq, flagACK, 1000, []byte("reordered"))
		sendWire(peer, c, 109, seq, flagRST, 1000, nil)
		wireOutput(t, peer)
		got, err := io.ReadAll(c)
		if string(got) != "response" || !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("read %q, %v", got, err)
		}
		if out := wireOutput(t, peer); len(out) != 0 {
			t.Fatalf("closed connection sent %+v", out)
		}
		if s.Stats().Connections != 0 {
			t.Fatal("drained connection retained")
		}
	})
}

func TestACKAtRightWindowEdge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, c, peer, seq := passiveConfigured(t, 100, 10000, Config{ReceiveBuffer: 4096}, false)
		if _, err := c.Write(make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		edge := c.rcvAdv
		c.mu.Unlock()
		// The first of the segments filling the window is missing.
		sendWire(peer, c, 1101, seq, flagACK, 10000, make([]byte, int(edge-1101)))
		wireOutput(t, peer)
		sendWire(peer, c, edge, seq+1000, flagACK, 10000, nil)
		if out := wireOutput(t, peer); len(out) != 0 {
			t.Fatalf("valid ACK answered with %+v", out)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.sndUna != seq+1000 {
			t.Fatal("valid ACK ignored")
		}
	})
}

func TestWriteWaitsForMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size = 2 << 20
		_, c, peer, seq := passiveConfigured(t, 100, 65535, Config{MemoryLimit: 1 << 20, SendBuffer: 4 << 20}, false)
		done := make(chan error, 1)
		go func() { _, err := c.Write(make([]byte, size)); done <- err }()
		una := seq
		for range 10000 {
			for _, s := range wireOutput(t, peer) {
				if end := s.seq + uint32(s.size); after(end, una) {
					una = end
				}
			}
			sendWire(peer, c, 101, una, flagACK, 65535, nil)
			if una-seq == size {
				break
			}
			time.Sleep(time.Millisecond)
		}
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil || una-seq != size {
				t.Fatalf("delivered %d: %v", una-seq, err)
			}
		default:
			t.Fatalf("writer stalled after %d bytes", una-seq)
		}
	})
}

func TestPMTUZeroUsesPlateau(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, c, peer, _ := passiveWire(t, 100, 10000)
		if _, err := c.Write(make([]byte, 1460)); err != nil {
			t.Fatal(err)
		}
		for _, want := range []int{1492, 1006, 508, 296, 68} {
			// Quote a full-sized packet of the current flight.
			original := peerPacket(t, peer)
			wireOutput(t, peer)
			reply, err := pmtuTestReply(original, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = peer.WritePacket(reply)
			synctest.Wait()
			c.mu.Lock()
			got := c.pathMSS + 40
			c.mu.Unlock()
			if got != want {
				t.Fatalf("packet of %d bytes: MTU %d, want %d", len(original.Data), got, want)
			}
		}
	})
}

func TestRepairedProbeDoesNotRetransmitNewData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, c, peer, seq := passiveConfigured(t, 100, 10000, Config{LossRecovery: "rack-tlp"}, false)
		seq = seedRecoveryRTT(t, c, peer, seq)
		if _, err := c.Write(make([]byte, 1460)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(400 * time.Millisecond)
		if out := wireOutput(t, peer); len(out) != 2 || out[0].seq != out[1].seq {
			t.Fatalf("expected data and its probe: %+v", out)
		}
		if _, err := c.Write(make([]byte, 2920)); err != nil {
			t.Fatal(err)
		}
		wireOutput(t, peer)
		time.Sleep(time.Millisecond)
		sendWire(peer, c, 101, seq+2920, flagACK, 10000, nil)
		if out := wireOutput(t, peer); len(out) != 0 {
			t.Fatalf("spurious retransmission %+v", out)
		}
	})
}

func TestSmallReadsLimitWindowUpdates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, c, peer, seq := passiveWire(t, 100, 10000)
		c.mu.Lock()
		size := int(c.rcvAdv - c.rcvNxt)
		c.mu.Unlock()
		for sent := 0; sent < size; {
			n := min(1460, size-sent)
			sendWire(peer, c, 101+uint32(sent), seq, flagACK, 10000, make([]byte, n))
			sent += n
			wireOutput(t, peer)
		}
		reads := 0
		for got := 0; got < size; reads++ {
			n, err := c.Read(make([]byte, 256))
			if err != nil {
				t.Fatal(err)
			}
			got += n
		}
		if out := wireOutput(t, peer); len(out) == 0 || len(out) > 10 {
			t.Fatalf("%d reads sent %d window updates", reads, len(out))
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.rcvAdv-c.rcvNxt < uint32(c.receiveLimit/2) {
			t.Fatal("drained buffer left the window closed")
		}
	})
}

type sendClock struct {
	congestion.Controller
	first time.Time
}

func (s *sendClock) OnPacketSent(p congestion.SentPacket) {
	if s.first.IsZero() {
		s.first = p.Now
	}
	s.Controller.OnPacketSent(p)
}

// A timer that waited for the connection lock must not record transmissions
// with the time at which it started waiting.
func TestTimerSendTimeFollowsLockWait(t *testing.T) {
	_, client, _, _ := passiveWire(t, 100, 10000, "bbr")
	client.mu.Lock()
	clock := &sendClock{Controller: client.controller}
	client.controller = clock
	client.paceAt = time.Now().Add(50 * time.Millisecond)
	client.mu.Unlock()
	if _, err := client.Write([]byte("paced")); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	if !clock.first.IsZero() {
		client.mu.Unlock()
		t.Fatal("pacing did not delay the write")
	}
	time.Sleep(150 * time.Millisecond) // The timer expires and waits for the lock.
	released := time.Now()
	client.mu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		client.mu.Lock()
		sent := clock.first
		client.mu.Unlock()
		if !sent.IsZero() {
			if sent.Before(released) {
				t.Fatalf("transmission recorded %v before the lock was available", released.Sub(sent))
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("paced data was not sent")
		}
	}
}
