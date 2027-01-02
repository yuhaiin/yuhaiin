package dataplane

import (
	"encoding/binary"
	"net/netip"
)

// routeTable maps an inner destination to the tunnel that carries it, by
// longest-prefix match in an uncompressed binary trie per address family.
//
// Nodes are never modified once they are reachable: insert and removeOwned copy
// the nodes along the path they change. A routeTable value is therefore a
// snapshot, which the packet path reads without a lock.
type routeTable struct {
	root4 *routeNode
	root6 *routeNode
}

type routeNode struct {
	child [2]*routeNode
	val   Tunnel
}

// addrBits holds an address in machine words, so that a walk extracts each bit
// with a shift. IPv4 occupies the top 32 bits of hi.
type addrBits struct{ hi, lo uint64 }

func bitsOf(a netip.Addr) addrBits {
	if a.Is4() {
		b := a.As4()
		return addrBits{hi: uint64(binary.BigEndian.Uint32(b[:])) << 32}
	}
	b := a.As16()
	return addrBits{hi: binary.BigEndian.Uint64(b[:8]), lo: binary.BigEndian.Uint64(b[8:])}
}

// bit returns bit i of the address (0 = most significant).
func (b addrBits) bit(i int) uint8 {
	if i < 64 {
		return uint8(b.hi>>(63-uint(i))) & 1
	}
	return uint8(b.lo>>(127-uint(i))) & 1
}

// rootFor returns the address of the trie root for a's family.
func (t *routeTable) rootFor(a netip.Addr) **routeNode {
	if a.Is4() {
		return &t.root4
	}
	return &t.root6
}

// insert adds or replaces the entry for p. The prefix's family selects the trie.
func (t *routeTable) insert(p netip.Prefix, v Tunnel) {
	p = p.Masked()
	root := t.rootFor(p.Addr())
	*root = withEntry(*root, bitsOf(p.Addr()), 0, p.Bits(), v)
}

// withEntry returns a copy of n with the entry at depth bits along a's path set
// to v, which may be nil. Only the path is copied.
func withEntry(n *routeNode, a addrBits, depth, bits int, v Tunnel) *routeNode {
	var cp routeNode
	if n != nil {
		cp = *n
	}
	if depth == bits {
		cp.val = v
		return &cp
	}
	b := a.bit(depth)
	cp.child[b] = withEntry(cp.child[b], a, depth+1, bits, v)
	return &cp
}

// removeOwned drops p's entry only while owner still holds it.
func (t *routeTable) removeOwned(p netip.Prefix, owner Tunnel) {
	p = p.Masked()
	if n := t.node(p); n != nil && n.val == owner {
		root := t.rootFor(p.Addr())
		*root = withEntry(*root, bitsOf(p.Addr()), 0, p.Bits(), nil)
	}
}

// node walks to p's node, or nil when the trie has no branch that far. p must
// already be masked.
func (t *routeTable) node(p netip.Prefix) *routeNode {
	n := *t.rootFor(p.Addr())
	a := bitsOf(p.Addr())
	for i := 0; n != nil && i < p.Bits(); i++ {
		n = n.child[a.bit(i)]
	}
	return n
}

// lookup returns the tunnel whose prefix matches a most specifically, or nil.
func (t *routeTable) lookup(a netip.Addr) Tunnel {
	n := *t.rootFor(a)
	bits := a.BitLen()
	ab := bitsOf(a)
	var best Tunnel
	for i := 0; n != nil; i++ {
		if n.val != nil {
			best = n.val
		}
		if i == bits {
			break
		}
		n = n.child[ab.bit(i)]
	}
	return best
}
