package fakeip

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/storage/sqldb"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/storage/sqlite"
)

func newTestSQLiteFakeIPPool(tb testing.TB, prefix netip.Prefix, maxNum int) (*SQLiteFakeIPPool, *sqldb.DB) {
	tb.Helper()

	store, err := storagesqlite.Open(tb.Context(), filepath.Join(tb.TempDir(), "state.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = store.Close() })

	pool, err := newSQLiteFakeIPPool(store.DB(), prefix, maxNum)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = pool.Close() })
	return pool, store.DB()
}

func TestSQLiteFakeIPPool(t *testing.T) {
	pool, _ := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/30"), 500)

	tests := []struct {
		domain string
		want   netip.Addr
	}{
		{"google.com", netip.MustParseAddr("10.0.0.0")},
		{"youtube.com", netip.MustParseAddr("10.0.0.1")},
		{"facebook.com", netip.MustParseAddr("10.0.0.2")},
		{"twitter.com", netip.MustParseAddr("10.0.0.3")},
	}

	for _, tt := range tests {
		got := pool.GetFakeIPForDomain(tt.domain)
		if got != tt.want {
			t.Errorf("GetFakeIPForDomain(%q) = %v, want %v", tt.domain, got, tt.want)
		}
	}

	got := pool.GetFakeIPForDomain("google.com")
	if got != netip.MustParseAddr("10.0.0.0") {
		t.Errorf("GetFakeIPForDomain(\"google.com\") = %v, want 10.0.0.0", got)
	}

	domain, ok := pool.GetDomainFromIP(netip.MustParseAddr("10.0.0.1"))
	if !ok || domain != "youtube.com" {
		t.Errorf("GetDomainFromIP(10.0.0.1) = %q, %v; want youtube.com, true", domain, ok)
	}
}

func TestSQLiteFakeIPPoolLRUEviction(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/24"), 2)

	ipA := pool.GetFakeIPForDomain("a.com")
	ipB := pool.GetFakeIPForDomain("b.com")
	if ipA.String() != "10.0.0.0" || ipB.String() != "10.0.0.1" {
		t.Fatalf("unexpected initial allocation a=%s b=%s", ipA, ipB)
	}

	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries
		SET last_used_at = CASE domain
			WHEN 'a.com' THEN 300
			WHEN 'b.com' THEN 100
			ELSE last_used_at
		END
		WHERE domain IN ('a.com', 'b.com')
	`); err != nil {
		t.Fatal(err)
	}

	ipC := pool.GetFakeIPForDomain("c.com")
	if ipC != ipB {
		t.Fatalf("expected c.com to reuse least recently used %s, got %s", ipB, ipC)
	}
	if domain, ok := pool.GetDomainFromIP(ipB); !ok || domain != "c.com" {
		t.Fatalf("expected %s to map to c.com, got %q ok=%v", ipB, domain, ok)
	}
	if ip := pool.GetFakeIPForDomain("a.com"); ip != ipA {
		t.Fatalf("expected a.com to keep %s, got %s", ipA, ip)
	}
}

// Fresh synthetic answers must not be reassigned while applications may cache
// them; when the pool is exhausted, allocation must fail instead of misrouting.
func TestSQLiteFakeIPPoolRecentReuseFailsClosed(t *testing.T) {
	pool, _ := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/30"), 2)
	a := pool.GetFakeIPForDomain("recent-a.example")
	b := pool.GetFakeIPForDomain("recent-b.example")
	if !a.IsValid() || !b.IsValid() {
		t.Fatal("failed initial allocation")
	}
	if got := pool.GetFakeIPForDomain("new.example"); got.IsValid() {
		t.Fatalf("reassigned recent FakeIP to new domain: %v", got)
	}
	if got, ok := pool.GetDomainFromIP(a); !ok || got != "recent-a.example" {
		t.Fatalf("stale mapping changed: %s (%v)", got, ok)
	}
}

// A live connection pins its old mapping even when its SQL last_used_at is
// eligible for eviction. Closing the connection releases that pin.
func TestSQLiteFakeIPPoolLeasedAddressNotReused(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/30"), 2)
	a := pool.GetFakeIPForDomain("pinned.example")
	b := pool.GetFakeIPForDomain("evictable.example")
	stale := time.Now().Add(-2 * fakeIPReuseGrace).UnixNano()
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries SET last_used_at = ?
		WHERE domain IN ('pinned.example', 'evictable.example')
	`, stale); err != nil {
		t.Fatal(err)
	}

	domain, release, ok := pool.LeaseDomainFromIP(a)
	if !ok || domain != "pinned.example" {
		t.Fatalf("could not pin mapping: %q %v", domain, ok)
	}
	if got := pool.GetFakeIPForDomain("replacement.example"); got != b {
		t.Fatalf("evicted pinned address, got %v want %v", got, b)
	}
	if got := pool.GetFakeIPForDomain("next.example"); got.IsValid() {
		t.Fatalf("evicted active or recently used address: %v", got)
	}
	release()
	release() // release is safe to call repeatedly
	// Finish the asynchronous touch before marking the released row stale again.
	if err := pool.flushTouches(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries SET last_used_at = ? WHERE domain = 'pinned.example'
	`, stale); err != nil {
		t.Fatal(err)
	}
	if got := pool.GetFakeIPForDomain("next.example"); got != a {
		t.Fatalf("expected released stale address %v, got %v", a, got)
	}
}

func TestSQLiteFakeIPPoolEvictsBeyondLeasedCandidates(t *testing.T) {
	const leasedCount = 300
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/23"), leasedCount+1)
	leased := make(map[netip.Addr]string, leasedCount)
	for i := range leasedCount {
		domain := fmt.Sprintf("leased-%d.example", i)
		ip := pool.GetFakeIPForDomain(domain)
		if !ip.IsValid() {
			t.Fatalf("could not allocate %s", domain)
		}
		got, release, ok := pool.LeaseDomainFromIP(ip)
		if !ok || got != domain {
			t.Fatalf("could not lease %s: got %q, %v", domain, got, ok)
		}
		t.Cleanup(release)
		leased[ip] = domain
	}
	evictable := pool.GetFakeIPForDomain("evictable.example")
	if !evictable.IsValid() {
		t.Fatal("could not allocate evictable mapping")
	}
	// Finish lazy touches before making the leased rows older than the only
	// eligible mapping, so eviction must scan past every leased candidate.
	if err := pool.flushTouches(t.Context()); err != nil {
		t.Fatal(err)
	}
	stale := time.Now().Add(-2 * fakeIPReuseGrace).UnixNano()
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries
		SET last_used_at = CASE domain
			WHEN 'evictable.example' THEN ?
			ELSE ?
		END
	`, stale+1, stale); err != nil {
		t.Fatal(err)
	}
	if got := pool.GetFakeIPForDomain("replacement.example"); got != evictable {
		t.Fatalf("expected unleased address %v beyond leased candidates, got %v", evictable, got)
	}
	for ip, want := range leased {
		if got, ok := pool.GetDomainFromIP(ip); !ok || got != want {
			t.Fatalf("leased address %v changed: got %q, %v; want %q", ip, got, ok, want)
		}
	}
}

func TestSQLiteFakeIPPoolReleaseRefreshesReuseGrace(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/30"), 1)
	ip := pool.GetFakeIPForDomain("long-lived.example")
	_, release, ok := pool.LeaseDomainFromIP(ip)
	if !ok {
		t.Fatal("could not lease mapping")
	}
	t.Cleanup(release)
	if err := pool.flushTouches(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Model a connection that stays active long after its initial lookup.
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries SET last_used_at = ? WHERE domain = 'long-lived.example'
	`, time.Now().Add(-2*fakeIPReuseGrace).UnixNano()); err != nil {
		t.Fatal(err)
	}
	releasedAt := time.Now().UnixNano()
	release()
	if got := pool.GetFakeIPForDomain("replacement.example"); got.IsValid() {
		t.Fatalf("released mapping was immediately recycled as %v", got)
	}
	if lastUsed := sqliteFakeIPLastUsed(t, db, "long-lived.example"); lastUsed < releasedAt {
		t.Fatalf("lease release did not update last use: got %d, want >= %d", lastUsed, releasedAt)
	}
}

func TestSQLiteFakeIPPoolReuseIncludesTouchInterval(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/30"), 1)
	ip := pool.GetFakeIPForDomain("batched.example")
	// Persisted timestamps can precede actual use by the touch interval. This
	// row may have been used less than one grace period ago despite its age.
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries SET last_used_at = ? WHERE domain = 'batched.example'
	`, time.Now().Add(-fakeIPReuseGrace-sqliteFakeIPTouchInterval/2).UnixNano()); err != nil {
		t.Fatal(err)
	}
	if got := pool.GetFakeIPForDomain("replacement.example"); got.IsValid() {
		t.Fatalf("mapping within the batching safety window was recycled as %v", got)
	}
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries SET last_used_at = ? WHERE domain = 'batched.example'
	`, time.Now().Add(-fakeIPReuseGrace-sqliteFakeIPTouchInterval-time.Second).UnixNano()); err != nil {
		t.Fatal(err)
	}
	if got := pool.GetFakeIPForDomain("replacement.example"); got != ip {
		t.Fatalf("mapping outside the batching safety window was not recycled: got %v, want %v", got, ip)
	}
}

func TestSQLiteFakeIPPoolLazyTouch(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/24"), 100)

	ip := pool.GetFakeIPForDomain("a.com")
	first := sqliteFakeIPLastUsed(t, db, "a.com")

	if got := pool.GetFakeIPForDomain("a.com"); got != ip {
		t.Fatalf("expected cached %s, got %s", ip, got)
	}
	if got := sqliteFakeIPLastUsed(t, db, "a.com"); got != first {
		t.Fatalf("recent domain hit updated last_used_at: got %d, want %d", got, first)
	}

	if _, ok := pool.GetDomainFromIP(ip); !ok {
		t.Fatalf("expected reverse hit for %s", ip)
	}
	if got := sqliteFakeIPLastUsed(t, db, "a.com"); got != first {
		t.Fatalf("recent reverse hit updated last_used_at: got %d, want %d", got, first)
	}

	stale := first - sqliteFakeIPTouchInterval.Nanoseconds() - 1
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries
		SET last_used_at = ?
		WHERE domain = 'a.com'
	`, stale); err != nil {
		t.Fatal(err)
	}
	pool.mu.Lock()
	pool.cache.removeDomain("a.com") // Reload the deliberately aged SQL fixture.
	pool.mu.Unlock()

	if got := pool.GetFakeIPForDomain("a.com"); got != ip {
		t.Fatalf("expected cached %s after stale touch, got %s", ip, got)
	}
	if err := pool.flushTouches(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := sqliteFakeIPLastUsed(t, db, "a.com"); got <= stale {
		t.Fatalf("stale domain hit did not update last_used_at: got %d, stale %d", got, stale)
	}
}

func TestSQLiteFakeIPPoolTouchRetryPreservesPendingUpdates(t *testing.T) {
	pool, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/24"), 100)

	ip := pool.GetFakeIPForDomain("retry.example")
	first := sqliteFakeIPLastUsed(t, db, "retry.example")
	stale := first - sqliteFakeIPTouchInterval.Nanoseconds() - 1
	if _, err := db.Write().ExecContext(t.Context(), `
		UPDATE fakeip_entries SET last_used_at = ? WHERE domain = 'retry.example'
	`, stale); err != nil {
		t.Fatal(err)
	}
	pool.mu.Lock()
	pool.cache.removeDomain("retry.example")
	pool.mu.Unlock()
	if got := pool.GetFakeIPForDomain("retry.example"); got != ip {
		t.Fatalf("expected cached %s, got %s", ip, got)
	}

	if _, err := db.Write().ExecContext(t.Context(), `
		CREATE TRIGGER fail_fakeip_touch BEFORE UPDATE OF last_used_at ON fakeip_entries
		BEGIN SELECT RAISE(ABORT, 'touch failure'); END
	`); err != nil {
		t.Fatal(err)
	}
	if err := pool.flushTouches(t.Context()); err == nil {
		t.Fatal("failed fakeip touch flush accepted")
	}
	if _, err := db.Write().ExecContext(t.Context(), `DROP TRIGGER fail_fakeip_touch`); err != nil {
		t.Fatal(err)
	}
	if err := pool.flushTouches(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := sqliteFakeIPLastUsed(t, db, "retry.example"); got <= stale {
		t.Fatalf("retried touch was lost: got %d, stale %d", got, stale)
	}
}

func TestSQLiteFakeIPTouchBurstSignalsOnce(t *testing.T) {
	p := &SQLiteFakeIPPool{touchDomains: make(map[string]int64), touchIPs: make(map[netip.Addr]int64), touchTrigger: make(chan struct{}, 1)}
	now := time.Now()
	stale := now.Add(-sqliteFakeIPTouchInterval - time.Second).UnixNano()
	p.touchDomain("first.example", now, stale)
	select {
	case <-p.touchTrigger:
	default:
		t.Fatal("first touch did not schedule a flush")
	}
	for range 100 {
		p.touchDomain("second.example", now, stale)
		p.touchIP(netip.MustParseAddr("10.0.0.1"), now, stale)
	}
	if len(p.touchTrigger) != 0 {
		t.Fatal("pending touch batch woke its worker again")
	}
}

func TestSQLiteFakeIPPoolPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	store, err := storagesqlite.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	prefix := netip.MustParsePrefix("192.168.1.0/24")
	pool1, err := newSQLiteFakeIPPool(store.DB(), prefix, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool1.Close() }()
	pool1.GetFakeIPForDomain("d1")
	pool1.GetFakeIPForDomain("d2")
	pool1.GetFakeIPForDomain("d3")

	pool2, err := newSQLiteFakeIPPool(store.DB(), prefix, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool2.Close() }()
	ip := pool2.GetFakeIPForDomain("d4")
	if ip.String() != "192.168.1.3" {
		t.Fatalf("expected persisted cursor to allocate 192.168.1.3, got %s", ip)
	}
}

func sqliteFakeIPLastUsed(tb testing.TB, db *sqldb.DB, domain string) int64 {
	tb.Helper()
	var lastUsedAt int64
	if err := db.Read().QueryRowContext(tb.Context(), `
		SELECT last_used_at
		FROM fakeip_entries
		WHERE domain = ?
	`, domain).Scan(&lastUsedAt); err != nil {
		tb.Fatal(err)
	}
	return lastUsedAt
}

func BenchmarkSQLiteFakeIPPool(b *testing.B) {
	const seededDomains = 4096
	prefix := netip.MustParsePrefix("10.0.0.0/8")

	b.Run("sqlite/new_domains", func(b *testing.B) {
		pool, _ := newTestSQLiteFakeIPPool(b, prefix, 65535)
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			pool.GetFakeIPForDomain(fmt.Sprintf("domain%d.com", i))
		}
	})

	b.Run("sqlite/hits", func(b *testing.B) {
		pool, _ := newTestSQLiteFakeIPPool(b, prefix, 65535)
		for i := range seededDomains {
			pool.GetFakeIPForDomain(fmt.Sprintf("domain%d.com", i))
		}
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			pool.GetFakeIPForDomain(fmt.Sprintf("domain%d.com", i%seededDomains))
		}
	})
}
