package resolver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

// blockingUpstream answers A queries once released.
type blockingUpstream struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingUpstream) wait() {
	b.entered <- struct{}{}
	<-b.release
}
func (b *blockingUpstream) LookupIP(context.Context, string, ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	b.wait()
	return &netapi.IPs{A: []net.IP{net.IPv4(192, 0, 2, 1)}}, nil
}
func (b *blockingUpstream) Raw(_ context.Context, q netapi.DNSQuestion) (*dns.Msg, error) {
	b.wait()
	msg := netapi.NewDNSMsg(q)
	msg.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Name, Class: dns.ClassINET, TTL: 60}, Addr: netip.MustParseAddr("192.0.2.1")}}
	return msg, nil
}
func (*blockingUpstream) Close() error { return nil }
func (*blockingUpstream) Name() string { return "blocking" }

func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked behind a slow upstream lookup", what)
	}
}

func TestSlowUpstreamDoesNotBlockFakeDNS(t *testing.T) {
	up := &blockingUpstream{entered: make(chan struct{}, 2), release: make(chan struct{})}
	releaseOnce := sync.OnceFunc(func() { close(up.release) })
	defer releaseOnce()
	f, err := NewFakeDNS(netapi.NewErrProxy(errors.New("test dialer")), up, t.TempDir()+"/state.db")
	if err != nil {
		t.Fatal(err)
	}
	question := netapi.DNSQuestion{Name: "slow.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	lookupDone := make(chan struct{})
	go func() {
		defer close(lookupDone)
		_, _ = f.LookupIP(netapi.WithContext(t.Context()), "slow.example") // disabled: upstream
	}()
	<-up.entered
	within(t, "Apply", func() {
		if err := f.Apply(contractresolver.FakeDNS{Enabled: true}); err != nil {
			t.Error(err)
		}
	})

	type result struct {
		msg *dns.Msg
		err error
	}
	raw := make(chan result, 1)
	go func() {
		msg, err := f.Raw(netapi.WithContext(t.Context()), question)
		raw <- result{msg, err}
	}()
	<-up.entered
	// Replacing the pool mid-query must neither wait nor break the query.
	within(t, "Reconfigure", func() {
		if err := f.Apply(contractresolver.FakeDNS{Enabled: true, IPv4Range: "10.9.0.0/16"}); err != nil {
			t.Error(err)
		}
	})
	releaseOnce()
	<-lookupDone
	r := <-raw
	if r.err != nil || len(r.msg.Answer) != 1 {
		t.Fatalf("in-flight query: %v, %v", r.msg, r.err)
	}
	if got := r.msg.Answer[0].(*dns.A).Addr; !netip.MustParsePrefix("10.9.0.0/16").Contains(got) {
		t.Fatalf("in-flight query used the retired pool: %v", got)
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Raw(netapi.WithContext(t.Context()), question); err == nil {
		t.Fatal("query after Close succeeded")
	}
	if _, err := f.LookupIP(netapi.WithContext(t.Context()), "slow.example"); err == nil {
		t.Fatal("lookup after Close succeeded")
	}
}
