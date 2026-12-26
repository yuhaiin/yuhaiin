package fakeip

import (
	"errors"
	"net/netip"
	"testing"

	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
)

func TestDeleteEntryRefusesLeasedAddress(t *testing.T) {
	v4, db := newTestSQLiteFakeIPPool(t, netip.MustParsePrefix("10.0.0.0/30"), 4)
	f := &FakeDNS{ipv4: v4, ipv6: v4}
	ip := v4.GetFakeIPForDomain("leased.example")
	_, release, ok := v4.LeaseDomainFromIP(ip)
	if !ok {
		t.Fatal("lease failed")
	}
	entry := contractresolver.FakeIPEntry{Domain: "leased.example", IP: ip.String()}
	if _, err := f.DeleteEntry(t.Context(), entry); !errors.Is(err, contractresolver.ErrFakeIPEntryInUse) {
		t.Fatalf("delete leased entry: %v", err)
	}

	// Even if the row disappears, a leased address must not be handed out.
	if _, err := db.Write().ExecContext(t.Context(), `DELETE FROM fakeip_entries`); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"a.example", "b.example", "c.example"} {
		if got := v4.GetFakeIPForDomain(domain); got == ip || !got.IsValid() {
			t.Fatalf("%s got %v while %v is leased", domain, got, ip)
		}
	}

	release()
	free := contractresolver.FakeIPEntry{Domain: "a.example", IP: v4.GetFakeIPForDomain("a.example").String()}
	if result, err := f.DeleteEntry(t.Context(), free); err != nil || result.Removed != 1 {
		t.Fatalf("delete free entry: %+v, %v", result, err)
	}
	_ = v4.Close()
	if _, err := f.DeleteEntry(t.Context(), free); err == nil {
		t.Fatal("deleted from a closed pool")
	}
}
