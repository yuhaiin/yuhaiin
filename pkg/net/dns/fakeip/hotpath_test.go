package fakeip

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func TestAllocationFlushesTouchesOnlyBeforeEviction(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/30"), 2)
	first := pool.GetFakeIPForDomain("first.example")
	old := time.Now().Add(-2 * fakeIPReuseGrace).UnixNano()
	if _, err := db.Write().ExecContext(t.Context(), `UPDATE fakeip_entries SET last_used_at = ?`, old); err != nil {
		t.Fatal(err)
	}
	pool.touchDomain("first.example", time.Now(), old)

	if !pool.GetFakeIPForDomain("second.example").IsValid() {
		t.Fatal("free address not allocated")
	}
	if got := sqliteFakeIPLastUsed(t, db, "first.example"); got != old {
		t.Error("allocating a free address wrote the pending touches")
	}
	// The pool is full now. The pending use protects the old address.
	if got := pool.GetFakeIPForDomain("third.example"); got.IsValid() {
		t.Errorf("recycled %v, first=%v", got, first)
	}
	if got := sqliteFakeIPLastUsed(t, db, "first.example"); got == old {
		t.Error("eviction ignored the pending touches")
	}
}

// Without a free address the scan of a pool below its limit must still recycle.
func TestScanWithoutFreeAddressEvicts(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/31"), 2)
	leased, old := pool.GetFakeIPForDomain("leased.example"), pool.GetFakeIPForDomain("old.example")
	_, release, ok := pool.LeaseDomainFromIP(leased)
	if !ok {
		t.Fatal("lease failed")
	}
	defer release()
	if _, err := db.Write().ExecContext(t.Context(), `DELETE FROM fakeip_entries WHERE domain = 'leased.example'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Write().ExecContext(t.Context(), `UPDATE fakeip_entries SET last_used_at = ?`, time.Now().Add(-2*fakeIPReuseGrace).UnixNano()); err != nil {
		t.Fatal(err)
	}
	if got := pool.GetFakeIPForDomain("new.example"); got != old {
		t.Fatalf("got %v, want %v", got, old)
	}
}

func TestLeaseDoesNotNeedWriteLock(t *testing.T) {
	pool, _ := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/30"), 4)
	ip := pool.GetFakeIPForDomain("app.example")
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, release, ok := pool.LeaseDomainFromIP(ip); ok {
			release()
		} else {
			t.Error("lease failed")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("lease of a cached address waits for readers")
	}
	if len(pool.active) != 0 {
		t.Fatalf("leases left: %v", pool.active)
	}
}

func TestCacheOnlyQueryDoesNotAllocate(t *testing.T) {
	v4, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/24"), 100)
	f := &FakeDNS{ipv4: v4, ipv6: v4}
	ctx := func() context.Context {
		ctx := netapi.WithContext(t.Context())
		ctx.ConnOptions().Resolver().SetFakeIPSkipCheckUpstream(true)
		return ctx
	}
	q := netapi.DNSQuestion{Name: "new.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if _, err := netapi.CachedDNS(ctx(), f, q); !errors.Is(err, netapi.ErrDNSCacheMiss) {
		t.Fatalf("probe: %v", err)
	}
	var count int
	if err := db.Read().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM fakeip_entries`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("probe stored %d entries, %v", count, err)
	}
	want, err := f.Raw(ctx(), q)
	if err != nil {
		t.Fatal(err)
	}
	got, err := netapi.CachedDNS(ctx(), f, q)
	if err != nil || got.Answer[0].(*dns.A).Addr != want.Answer[0].(*dns.A).Addr {
		t.Fatalf("cached answer: %v, %v", got, err)
	}
}
