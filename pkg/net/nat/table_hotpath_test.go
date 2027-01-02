package nat

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxyauth"
)

// A control whose connection does not close must not delay the others.
func TestCleanerDoesNotWaitForSlowSource(t *testing.T) {
	table := &Table{stop: make(chan struct{}), done: make(chan struct{}), cleanerWake: make(chan struct{}, 1)}
	release := make(chan struct{})
	slow, fast := NewSourceChan(nil, nil), NewSourceChan(nil, nil)
	slow.workers.Go(func() { <-release })
	old := time.Now().Add(-time.Hour)
	for key, source := range map[uint64]*SourceControl{1: slow, 2: fast} {
		source.loopStopTime.Store(&old)
		table.sourceControl.Store(key, source)
	}
	go table.runCleaner(func() time.Duration { return time.Millisecond })
	table.cleanerWake <- struct{}{}
	awaitClosed(t, fast.done)
	awaitClosed(t, slow.ctx.Done())
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, ok := table.sourceControl.Load(1); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slow source not removed")
		}
	}

	// Close still waits until every control has released its resources.
	closed := make(chan struct{})
	go func() { _ = table.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("table closed before its retired source")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	awaitClosed(t, closed)
	awaitClosed(t, slow.done)
}

func TestSourceKeySeparatesTrust(t *testing.T) {
	src := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
	packet := func(credential, inbound string) *netapi.Packet {
		p := netapi.NewPacket(src, netapi.EmptyAddr, nil, nil, netapi.WithInboundID(inbound))
		if credential != "" {
			p.Identity = &proxyauth.Identity{CredentialID: credential, Context: t.Context()}
		}
		return p
	}
	table := &Table{}
	seen := map[sourceKey]string{}
	for name, p := range map[string]*netapi.Packet{
		"anonymous": packet("", "in"), "alice": packet("alice", "in"), "bob": packet("bob", "in"), "alice on another inbound": packet("alice", "other"),
	} {
		key, err := table.sourceKey(p)
		if err != nil {
			t.Fatal(err)
		}
		if other, ok := seen[key]; ok {
			t.Errorf("%s shares the source of %s", name, other)
		}
		seen[key] = name
		if again, _ := table.sourceKey(p); again != key {
			t.Errorf("%s: unstable key", name)
		}
	}
}

func TestIdentityContextFollowsPacketIdentity(t *testing.T) {
	u := &SourceControl{ctx: t.Context()}
	alice, bob := &proxyauth.Identity{Context: context.Background()}, &proxyauth.Identity{Context: context.Background()}
	for _, identity := range []*proxyauth.Identity{nil, alice, alice, bob, nil, alice} {
		if got := netapi.TrafficIdentity(u.identityContext(identity)); got != identity {
			t.Fatalf("got %p, want %p", got, identity)
		}
	}
}
