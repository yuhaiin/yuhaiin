package nat

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/access"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func TestReplyBindingSurvivesFreshDatagramAddresses(t *testing.T) {
	source := NewSourceChan(nil, nil)
	defer source.Close()
	dst, _ := netapi.ParseAddressPort("udp", "192.0.2.20", 443)
	bind := func(port int, write netapi.WriteBackFunc) *replyBinding {
		pkt := netapi.NewPacket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, dst, nil, write)
		defer pkt.DecRef()
		source.bindReply(pkt)
		return source.reply.Load()
	}
	ok := func(b []byte, _ net.Addr) (int, error) { return len(b), nil }
	closed := func([]byte, net.Addr) (int, error) { return 0, net.ErrClosed }

	first := bind(1000, ok)
	if bind(1000, ok) != first || first.ctx.Err() != nil {
		t.Fatal("same client address canceled the active reply binding")
	}
	second := bind(1001, closed)
	if second == first || first.ctx.Err() == nil {
		t.Fatal("a different client port did not migrate")
	}
	if err := source.writeReply(t.Context(), []byte("x"), dst, dst); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if bind(1001, ok) == second {
		t.Fatal("closed inbound transport kept its binding after the address was reused")
	}
	if err := source.writeReply(t.Context(), []byte("x"), dst, dst); err != nil {
		t.Fatal(err)
	}
}

// denyReplies allows the outbound direction and rejects replies while set.
type denyReplies struct {
	deny  atomic.Bool
	calls atomic.Int32
}

func (*denyReplies) Managed(netapi.TrafficSubject) bool    { return true }
func (*denyReplies) Preflight(netapi.TrafficSubject) error { return nil }
func (*denyReplies) Decide(netapi.TrafficSubject, netapi.Address, netapi.Address) contract.Decision {
	return contract.Decision{Allowed: true}
}
func (d *denyReplies) NewSession(netapi.TrafficSubject, func(error), ...func()) (netapi.TrafficAccessSession, error) {
	return d, nil
}
func (d *denyReplies) Authorize(netapi.Address, net.Addr) error {
	if d.deny.Load() {
		d.calls.Add(1)
		return netapi.ErrTrafficAccessDenied
	}
	return nil
}
func (*denyReplies) Close() {}

func TestDeniedRepliesDoNotCloseOutboundSocket(t *testing.T) {
	access := &denyReplies{}
	u, err := newSourceChanWithAccess(nil, nil, nil, nil, nil, access, netapi.TrafficSubject{})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	local, remote := net.Pipe()
	defer remote.Close()
	conn := &lifecyclePacketConn{Conn: local, reading: make(chan struct{}), writing: make(chan struct{}), closed: make(chan struct{})}
	wrapped := &wrapConn{PacketConn: conn}
	defer wrapped.Close()
	addr, _ := netapi.ParseAddressPort("udp", "192.0.2.1", 53)

	access.deny.Store(true)
	const rejected = 20 // Exceeds the consecutive transport-error threshold.
	for range rejected {
		u.receivedPackets.Push(sentPacket{conn: wrapped, from: addr, real: addr})
	}
	u.notifyReceivedPacket <- struct{}{}
	for deadline := time.Now().Add(5 * time.Second); access.calls.Load() < rejected; {
		if time.Now().After(deadline) {
			t.Fatalf("processed %d replies", access.calls.Load())
		}
		time.Sleep(time.Millisecond)
	}
	// Close joins runReply, so every rejection above has been fully handled.
	_ = u.Close()
	select {
	case <-conn.closed:
		t.Fatal("access control rejections closed a healthy outbound socket")
	default:
	}
}

// Joining a retired source can wait for I/O. That must not hold the table lock.
func TestRetiredSourceJoinDoesNotBlockTable(t *testing.T) {
	table := NewTable(nil, lifecycleDialer{dial: func(ctx context.Context) (net.PacketConn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	release := make(chan struct{})
	old := NewSourceChan(nil, nil)
	pkt := lifecyclePacket()
	defer pkt.DecRef()
	entered := make(chan struct{})
	old.reply.Store(&replyBinding{ctx: t.Context(), cancel: func() {}, writer: netapi.WriteBackFunc(func(b []byte, _ net.Addr) (int, error) {
		close(entered)
		<-release // an inbound transport that ignores cancellation
		return len(b), nil
	})})
	addr := pkt.Dst()
	old.receivedPackets.Push(sentPacket{from: addr, real: addr})
	old.notifyReceivedPacket <- struct{}{}
	awaitClosed(t, entered)
	old.close()
	table.sourceControl.Store(pkt.Src().(netapi.Address).Comparable(), old)

	writeDone := make(chan struct{})
	go func() { defer close(writeDone); _ = table.Write(context.Background(), pkt) }()
	for {
		if _, ok := table.sourceControl.Load(pkt.Src().(netapi.Address).Comparable()); !ok {
			break // Write is now joining old
		}
		time.Sleep(time.Millisecond)
	}
	closeDone := make(chan struct{})
	go func() { defer close(closeDone); _ = table.Close() }()
	select {
	case <-closeDone:
	case <-time.After(5 * time.Second):
		t.Error("Table.Close waited for an unrelated retired source")
	}
	close(release)
	awaitClosed(t, writeDone)
	awaitClosed(t, closeDone)
}
