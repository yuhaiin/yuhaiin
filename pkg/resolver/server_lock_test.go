package resolver

import (
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

// A client that does not take its answer must not block a server change.
func TestSlowAnswerDoesNotBlockSetServer(t *testing.T) {
	question := netapi.DNSQuestion{Name: "slow.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	query := netapi.NewDNSMsg(question)
	query.Response = false
	wire, err := netapi.PackDNSWire(query)
	if err != nil {
		t.Fatal(err)
	}
	server := NewDNSServer(netapi.ErrorResolver(nil))
	t.Cleanup(func() { _ = server.Close() })
	writing, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	packet := netapi.NewPacket(nil, nil, wire, nil)
	go func() {
		defer close(done)
		_ = server.DoDatagram(t.Context(), &netapi.DNSRawRequest{Question: packet, WriteBack: func([]byte) error {
			close(writing)
			<-release
			return nil
		}})
	}()
	select {
	case <-writing:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	// The change itself waits for the old agent; only the lock matters here.
	if !server.mu.TryLock() {
		t.Error("the answer is written with the server locked")
	} else {
		server.mu.Unlock()
	}
	close(release)
	<-done
}
