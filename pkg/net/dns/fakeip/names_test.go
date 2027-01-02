package fakeip

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/svcb"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type upstreamStub struct {
	netapi.Resolver
	calls  int
	answer func(netapi.DNSQuestion) *dns.Msg
}

func (u *upstreamStub) Raw(_ context.Context, req netapi.DNSQuestion) (*dns.Msg, error) {
	u.calls++
	return u.answer(req), nil
}

func newTestFakeDNS(t *testing.T, upstream netapi.Resolver) *FakeDNS {
	t.Helper()
	f, err := NewFakeDNS(upstream, netip.MustParsePrefix("198.18.0.0/24"), netip.MustParsePrefix("2001:2::/64"), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func entryTotal(t *testing.T, f *FakeDNS) int {
	t.Helper()
	_, total, err := f.ListEntries(t.Context(), 1, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	return total
}

func TestFakeIPIgnoresNameCase(t *testing.T) {
	f := newTestFakeDNS(t, nil)
	first, err := f.LookupIP(t.Context(), "app.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"App.Example", "APP.example."} {
		got, err := f.LookupIP(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		if !got.A[0].Equal(first.A[0]) || !got.AAAA[0].Equal(first.AAAA[0]) {
			t.Fatalf("%s got its own addresses: %v, want %v", name, got, first)
		}
	}
	if total := entryTotal(t, f); total != 2 {
		t.Fatalf("stored %d mappings, want one per family", total)
	}

	ip, _ := netip.AddrFromSlice(first.A[0])
	b := ip.Unmap().As4()
	name := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}).String() + ".IN-ADDR.ARPA."
	msg, err := f.Raw(netapi.WithContext(t.Context()), netapi.DNSQuestion{Name: name, Qtype: dns.TypePTR, Qclass: dns.ClassINET})
	if err != nil || len(msg.Answer) != 1 || msg.Answer[0].(*dns.PTR).Ptr != "app.example." {
		t.Fatalf("uppercase PTR: %v, %v", msg, err)
	}
}

func TestFakeIPRootName(t *testing.T) {
	upstream := &upstreamStub{answer: netapi.NewDNSMsg}
	f := newTestFakeDNS(t, upstream)
	if _, err := f.Raw(netapi.WithContext(t.Context()), netapi.DNSQuestion{Name: ".", Qtype: dns.TypeA, Qclass: dns.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.LookupIP(t.Context(), "."); err == nil {
		t.Fatal("root name got a FakeIP")
	}
	if total := entryTotal(t, f); total != 0 || upstream.calls != 1 {
		t.Fatalf("mappings=%d upstream calls=%d", total, upstream.calls)
	}
}

func TestRetrieveIPFromPtrRejectsMalformedIPv6(t *testing.T) {
	const valid = "4.9.0.0.a.1.8.6.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.0.0.7.4.6.0.6.2.IP6.Arpa."
	if ip, err := RetrieveIPFromPtr(valid); err != nil || ip.String() != "2606:4700:20::681a:94" {
		t.Fatalf("mixed-case suffix: %v, %v", ip, err)
	}
	for _, name := range []string{
		"g" + valid[1:],               // not a hex digit
		"4x" + valid[2:],              // not a separator
		valid[:62] + "-" + valid[63:], // most significant nibble
	} {
		if ip, err := RetrieveIPFromPtr(name); err == nil {
			t.Fatalf("%s parsed as %v", name, ip)
		}
	}
}

func TestHTTPSAnswerDoesNotLeakAddresses(t *testing.T) {
	real4 := &dns.A{Hdr: dns.Header{Name: "cdn.example.", Class: dns.ClassINET}}
	real4.Addr = netip.MustParseAddr("203.0.113.8")
	real6 := &dns.AAAA{Hdr: dns.Header{Name: "cdn.example.", Class: dns.ClassINET}}
	real6.Addr = netip.MustParseAddr("2001:db8::8")
	signature := &dns.RRSIG{Hdr: dns.Header{Name: "cdn.example.", Class: dns.ClassINET}}
	signature.TypeCovered = dns.TypeA
	other := &dns.TXT{Hdr: dns.Header{Name: "cdn.example.", Class: dns.ClassINET}}

	for _, tt := range []struct {
		name     string
		priority uint16
		target   string
		mappings int
	}{
		{"alias", 0, "cdn.example.", 0},
		{"other target", 1, "cdn.example.", 0},
		{"own target", 1, ".", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			record := &dns.HTTPS{}
			record.Hdr = dns.Header{Name: "app.example.", Class: dns.ClassINET}
			record.Priority, record.Target = tt.priority, tt.target
			if tt.priority != 0 {
				record.Value = []svcb.Pair{&svcb.IPV4HINT{Hint: []netip.Addr{real4.Addr}}}
			}
			var cached *dns.Msg
			f := newTestFakeDNS(t, &upstreamStub{answer: func(req netapi.DNSQuestion) *dns.Msg {
				cached = netapi.NewDNSMsg(req)
				cached.Answer = []dns.RR{record}
				cached.Extra = []dns.RR{real4, other, real6, signature}
				return cached
			}})
			msg, err := f.Raw(netapi.WithContext(t.Context()), netapi.DNSQuestion{Name: "app.example.", Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET})
			if err != nil {
				t.Fatal(err)
			}
			if len(msg.Extra) != 1 || msg.Extra[0] != dns.RR(other) {
				t.Fatalf("additional section: %v", msg.Extra)
			}
			for _, value := range msg.Answer[0].(*dns.HTTPS).Value {
				if hint, ok := value.(*svcb.IPV4HINT); ok && hint.Hint[0] == real4.Addr {
					t.Fatal("real address hint kept")
				}
			}
			if len(cached.Extra) != 4 {
				t.Fatal("modified the message shared with the upstream cache")
			}
			items, _, err := f.ListEntries(t.Context(), 1, 10, "")
			if err != nil {
				t.Fatal(err)
			}
			ipv4 := 0
			for _, item := range items {
				if netip.MustParseAddr(item.IP).Is4() {
					ipv4++
				}
			}
			if ipv4 != tt.mappings {
				t.Fatalf("allocated %d IPv4 FakeIPs, want %d", ipv4, tt.mappings)
			}
		})
	}
}

// A failed read must not look like a missing mapping, which would give the
// domain a new address, or an address a second domain.
func TestFakeIPReadErrorIsNotAbsence(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/28"), 500)
	ip := pool.GetFakeIPForDomain("app.example")
	pool.cache.removeDomain("app.example")
	_ = pool.lookupDomainStmt.Close()
	if got := pool.GetFakeIPForDomain("app.example"); got.IsValid() {
		t.Fatalf("allocated %v although the mapping could not be read", got)
	}
	if domain, ok := pool.GetDomainFromIP(ip); !ok || domain != "app.example" {
		t.Fatalf("mapping of %v lost: %q, %v", ip, domain, ok)
	}

	tx, err := db.Write().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := pool.nextAvailable(canceled, tx); err == nil {
		t.Fatalf("handed out %v without knowing whether it is free", got)
	}
}
