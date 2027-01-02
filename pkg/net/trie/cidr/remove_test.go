package cidr

import (
	"net/netip"
	"testing"
)

func countNodes[T comparable](t *Trie[T]) int {
	if t == nil {
		return 0
	}
	return 1 + countNodes(t.left) + countNodes(t.right)
}

func TestRemovePrunesUnusedNodes(t *testing.T) {
	c := NewCidr[string]()
	for _, prefix := range []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.3/32", "0.0.0.0/0", "2001:db8::1/128"} {
		c.InsertCIDR(netip.MustParsePrefix(prefix), prefix)
	}

	c.RemoveCIDR(netip.MustParsePrefix("10.1.2.3/32"))
	if got := countNodes(c.v4CidrTrie); got != 17 {
		t.Errorf("nodes=%d, want the root and 16 levels", got)
	}
	// A prefix above others keeps the path to them.
	c.RemoveCIDR(netip.MustParsePrefix("10.0.0.0/8"))
	if got := c.Search("10.1.2.3"); len(got) != 2 || got[0] != "0.0.0.0/0" || got[1] != "10.1.0.0/16" {
		t.Errorf("got %v", got)
	}
	c.RemoveIP(netip.MustParseAddr("10.1.0.0"), 16)
	c.RemoveIP(netip.MustParseAddr("2001:db8::1"), 128)
	if v4, v6 := countNodes(c.v4CidrTrie), countNodes(c.v6CidrTrie); v4 != 1 || v6 != 1 {
		t.Errorf("nodes left: v4=%d v6=%d, want the roots", v4, v6)
	}
	if got := c.Search("10.1.2.3"); len(got) != 1 {
		t.Errorf("default prefix lost: %v", got)
	}
	c.RemoveCIDR(netip.MustParsePrefix("0.0.0.0/0"))
	c.RemoveCIDR(netip.MustParsePrefix("0.0.0.0/0"))
	if got := c.Search("10.1.2.3"); len(got) != 0 {
		t.Errorf("got %v after removing everything", got)
	}
}
