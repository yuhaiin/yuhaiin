package resolver

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type rawFunc func(netapi.DNSQuestion) (*dns.Msg, error)

func (rawFunc) LookupIP(context.Context, string, ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	return nil, netapi.ErrDNSCacheMiss
}
func (f rawFunc) Raw(_ context.Context, q netapi.DNSQuestion) (*dns.Msg, error) { return f(q) }
func (rawFunc) Close() error                                                    { return nil }
func (rawFunc) Name() string                                                    { return "raw" }

func TestGetMissingResolverFallsBack(t *testing.T) {
	r := NewResolver(nil)
	if got := r.Get("missing", "also-missing"); got != netapi.Bootstrap() {
		t.Fatalf("got %v, want bootstrap", got)
	}
}

func TestHostsRaw(t *testing.T) {
	upstream := 0
	h := NewHosts(nil, rawFunc(func(netapi.DNSQuestion) (*dns.Msg, error) {
		upstream++
		return new(dns.Msg), nil
	}))
	h.Apply(map[string]string{"v4.example": "203.0.113.7", "v6.example": "2001:db8::7"})
	raw := func(name string, typ uint16) (*dns.Msg, error) {
		return h.Raw(netapi.WithContext(t.Context()), netapi.DNSQuestion{Name: name, Qtype: typ, Qclass: dns.ClassINET})
	}

	msg, err := raw("v4.example.", dns.TypeAAAA)
	if err != nil || msg.Rcode != dns.RcodeSuccess || len(msg.Answer) != 0 || upstream != 0 {
		t.Fatalf("AAAA for an IPv4 entry must be a local NODATA: %v, %v, upstream=%d", msg, err, upstream)
	}
	msg, err = raw("v6.example.", dns.TypeAAAA)
	if err != nil || len(msg.Answer) != 1 || msg.Answer[0].(*dns.AAAA).Addr != netip.MustParseAddr("2001:db8::7") {
		t.Fatalf("AAAA: %v, %v", msg, err)
	}
	// Without the trailing dot the last character must not be cut off.
	msg, err = raw("v4.example", dns.TypeA)
	if err != nil || len(msg.Answer) != 1 {
		t.Fatalf("relative name: %v, %v", msg, err)
	}
	if _, err = raw("", dns.TypeA); err == nil {
		t.Fatal("empty name accepted")
	}
	if _, err = raw(".", dns.TypeA); err != nil || upstream != 1 {
		t.Fatalf("root name: %v, upstream=%d", err, upstream)
	}

	const ptr = "7.113.0.203.in-addr.arpa."
	msg, err = raw(ptr, dns.TypePTR)
	if err != nil || len(msg.Answer) != 1 {
		t.Fatalf("PTR: %v, %v", msg, err)
	}
	if hdr := msg.Answer[0].Header(); hdr.Name != ptr || hdr.TTL == 0 || hdr.Class != dns.ClassINET {
		t.Fatalf("PTR header: %+v", hdr)
	}
}

func TestHostsPTRDoesNotShareStoreSlice(t *testing.T) {
	h := NewHosts(nil, rawFunc(func(netapi.DNSQuestion) (*dns.Msg, error) { return new(dns.Msg), nil }))
	ip := netip.MustParseAddr("127.0.0.1") // also present in the system hosts file
	names := make([]string, 1, 8)
	names[0] = "a.example"
	h.store.PtrMap[ip] = names

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, _ = h.Raw(netapi.WithContext(t.Context()), netapi.DNSQuestion{Name: "1.0.0.127.in-addr.arpa.", Qtype: dns.TypePTR})
		})
	}
	wg.Wait()
	if got := names[:2][1]; got != "" {
		t.Fatalf("lookup wrote %q into the hosts store", got)
	}
}
