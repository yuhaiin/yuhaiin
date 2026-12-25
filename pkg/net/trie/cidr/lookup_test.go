package cidr

import (
	"net"
	"net/netip"
	"testing"
)

func TestLookupLongestPrefix(t *testing.T) {
	c := NewCidr[string]()
	// More-specific routes must survive a later parent or default route.
	for _, v := range [][2]string{
		{"10.1.0.0/16", "specific"},
		{"10.0.0.0/8", "broad"},
		{"0.0.0.0/0", "default"},
		{"2001:db8::/32", "specific6"},
		{"::/0", "default6"},
	} {
		c.InsertCIDR(netip.MustParsePrefix(v[0]), v[1])
	}
	check := func(ip, want string) {
		t.Helper()
		if got, ok := c.LookupIP(net.ParseIP(ip)); !ok || got != want {
			t.Errorf("LookupIP(%s) = %q, %v; want %q", ip, got, ok, want)
		}
	}
	check("10.1.2.3", "specific")
	check("10.2.3.4", "broad")
	check("8.8.8.8", "default")
	check("2001:db8::1", "specific6")
	check("2001:4860::8888", "default6")

	c.InsertCIDR(netip.MustParsePrefix("10.0.0.0/8"), "updated")
	check("10.1.2.3", "specific")
	check("10.2.3.4", "updated")

	if got, ok := NewCidr[string]().LookupIP(net.ParseIP("10.1.2.3")); ok {
		t.Errorf("empty matcher returned %q", got)
	}
}

func TestInvalidIPDoesNotMatchDefault(t *testing.T) {
	c := NewCidr[string]()
	c.InsertCIDR(netip.MustParsePrefix("::/0"), "default")
	for _, ip := range []net.IP{nil, {}, {192, 0, 2}, make(net.IP, 15), make(net.IP, 17)} {
		if mark, ok := c.LookupIP(ip); ok {
			t.Errorf("invalid IP %x matched %q", []byte(ip), mark)
		}
		if marks := c.SearchIP(ip); len(marks) != 0 {
			t.Errorf("invalid IP %x matched %q", []byte(ip), marks)
		}
	}

	trie := NewTrie[string]()
	trie.Insert(nil, 0, "invalid")
	if mark, ok := trie.Lookup(net.ParseIP("2001:db8::1")); ok {
		t.Fatalf("invalid insertion supplied default %q", mark)
	}
}
