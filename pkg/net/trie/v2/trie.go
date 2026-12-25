// Package trie matches domain and CIDR rules in memory. The disk subpackage
// answers the same queries from memory-mapped files.
package trie

import (
	"iter"
	"net/netip"
	"strings"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/trie/v2/cidr"
	"github.com/Asutorufa/yuhaiin/pkg/net/trie/v2/domain"
)

type Trie[T comparable] struct {
	cidr   *cidr.Cidr[T]
	domain *domain.Fqdn[T]
}

func NewTrie[T comparable]() *Trie[T] {
	return &Trie[T]{cidr: cidr.NewCidr[T](), domain: domain.NewTrie[T]()}
}

// ParsePrefix returns the prefix described by an IP prefix or address rule. Any
// other rule is a domain pattern.
func ParsePrefix(rule string) (netip.Prefix, bool) {
	// Lists consist mostly of domains, so skip the parsers and the errors they
	// allocate: every IP rule contains a colon or ends with a digit.
	if rule == "" {
		return netip.Prefix{}, false
	}
	if last := rule[len(rule)-1]; (last < '0' || last > '9') && strings.IndexByte(rule, ':') < 0 {
		return netip.Prefix{}, false
	}
	if prefix, err := netip.ParsePrefix(rule); err == nil {
		return prefix, true
	}
	if addr, err := netip.ParseAddr(rule); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}

func (x *Trie[T]) Insert(str string, mark T) {
	if str == "" {
		return
	}
	if prefix, ok := ParsePrefix(str); ok {
		x.cidr.InsertCIDR(prefix, mark)
		return
	}
	x.domain.Insert(str, mark)
}

func (x *Trie[T]) Batch(rules iter.Seq2[string, T]) error {
	for str, mark := range rules {
		x.Insert(str, mark)
	}
	return nil
}

func (x *Trie[T]) SearchFqdn(addr netapi.Address) []T {
	if !addr.IsFqdn() {
		return x.cidr.SearchIP(addr.(netapi.IPAddress).AddrPort().Addr().AsSlice())
	}

	return x.domain.Search(addr)
}

func (x *Trie[T]) Remove(str string, mark T) {
	if str == "" {
		return
	}
	if prefix, ok := ParsePrefix(str); ok {
		x.cidr.RemoveCIDR(prefix)
		return
	}
	x.domain.Remove(str, mark)
}

// Close implements the lifecycle shared with the disk index.
func (x *Trie[T]) Close() error { return nil }
