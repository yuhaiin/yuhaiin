package cidr

import (
	"fmt"
	"net"
	"net/netip"
)

// Cidr cidr matcher
type Cidr[T comparable] struct {
	v4CidrTrie *Trie[T]
	v6CidrTrie *Trie[T]
}

// InsetOneCIDR Insert one CIDR to cidr matcher
func (c *Cidr[T]) Insert(cidr string, mark T) error {
	ipNet, err := netip.ParsePrefix(cidr)
	if err != nil {
		return fmt.Errorf("parse cidr [%s] failed: %w", cidr, err)
	}
	c.InsertCIDR(ipNet, mark)
	return nil
}

func (c *Cidr[T]) RemoveCIDR(ipNet netip.Prefix) {
	if !ipNet.IsValid() {
		return
	}
	ipNet = normalizePrefix(ipNet)
	addr := ipNet.Addr()
	if addr.Is4() {
		c.remove(c.v4CidrTrie, addr.AsSlice(), ipNet.Bits())
	} else {
		c.remove(c.v6CidrTrie, addr.AsSlice(), ipNet.Bits())
	}
}
func (c *Cidr[T]) RemoveIP(ipNet netip.Addr, maskSize int) {
	if !ipNet.IsValid() || maskSize < 0 || maskSize > ipNet.BitLen() {
		return
	}
	ipNet, maskSize = normalizeAddrMask(ipNet, maskSize)
	if ipNet.Is4() {
		c.remove(c.v4CidrTrie, ipNet.AsSlice(), maskSize)
	} else {
		c.remove(c.v6CidrTrie, ipNet.AsSlice(), maskSize)
	}
}

func (c *Cidr[T]) remove(trie *Trie[T], ip []byte, maskSize int) {
	r := trie
	bitCount := 0
	for i := range ip {
		for b := byte(128); b != 0 && bitCount < maskSize; b >>= 1 {
			if r == nil {
				return
			}
			if ip[i]&b != 0 {
				r = r.right
			} else {
				r = r.left
			}
			bitCount++
		}
	}
	if r != nil {
		r.marks = nil
	}
}

func (c *Cidr[T]) InsertCIDR(ipNet netip.Prefix, mark T) {
	if !ipNet.IsValid() {
		return
	}
	ipNet = normalizePrefix(ipNet)
	if ipNet.Addr().Is4() {
		c.v4CidrTrie.Insert(ipNet.Addr().AsSlice(), ipNet.Bits(), mark)
	} else {
		c.v6CidrTrie.Insert(ipNet.Addr().AsSlice(), ipNet.Bits(), mark)
	}
}

func (c *Cidr[T]) InsertIP(ip netip.Addr, maskSize int, mark T) {
	if !ip.IsValid() || maskSize < 0 || maskSize > ip.BitLen() {
		return
	}
	ip, maskSize = normalizeAddrMask(ip, maskSize)
	if ip.Is4() {
		c.v4CidrTrie.Insert(ip.AsSlice(), maskSize, mark)
	} else {
		c.v6CidrTrie.Insert(ip.AsSlice(), maskSize, mark)
	}
}

func normalizePrefix(prefix netip.Prefix) netip.Prefix {
	addr, bits := prefix.Addr(), prefix.Bits()
	if addr.Is4In6() {
		if bits >= 96 {
			return netip.PrefixFrom(addr.Unmap(), bits-96).Masked()
		}
		if prefix.Contains(netip.MustParseAddr("::ffff:0:0")) {
			return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		}
	}
	return prefix.Masked()
}

func normalizeAddrMask(addr netip.Addr, bits int) (netip.Addr, int) {
	if addr.Is4In6() {
		if bits >= 96 {
			return addr.Unmap(), bits - 96
		}
		if netip.PrefixFrom(addr, bits).Masked().Contains(netip.MustParseAddr("::ffff:0:0")) {
			return netip.IPv4Unspecified(), 0
		}
	}
	return addr, bits
}

// MatchWithTrie match ip with trie
func (c *Cidr[T]) Search(ip string) []T {
	iP := net.ParseIP(ip)
	if iP == nil {
		return nil
	}
	return c.SearchIP(iP)
}

func (c *Cidr[T]) SearchIP(ip net.IP) []T {
	if x := ip.To4(); x != nil {
		return c.v4CidrTrie.Search(x)
	} else {
		return c.v6CidrTrie.Search(ip.To16())
	}
}

// LookupIP returns the mark of the longest prefix that contains ip.
func (c *Cidr[T]) LookupIP(ip net.IP) (mark T, ok bool) {
	if x := ip.To4(); x != nil {
		return c.v4CidrTrie.Lookup(x)
	}
	return c.v6CidrTrie.Lookup(ip.To16())
}

func NewCidr[T comparable]() *Cidr[T] {
	cidrMapper := new(Cidr[T])
	cidrMapper.v4CidrTrie = NewTrie[T]()
	cidrMapper.v6CidrTrie = NewTrie[T]()
	return cidrMapper
}

// Clear removes all prefixes while retaining the matcher instance.
func (c *Cidr[T]) Clear() error {
	c.v4CidrTrie = NewTrie[T]()
	c.v6CidrTrie = NewTrie[T]()
	return nil
}

// Close implements the lifecycle shared by memory and disk CIDR matchers.
func (c *Cidr[T]) Close() error { return nil }
