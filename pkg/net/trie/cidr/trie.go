package cidr

import (
	"net"
	"slices"
)

type Trie[T comparable] struct {
	left  *Trie[T] // bit=0
	right *Trie[T] // bit=1

	marks []T
}

func NewTrie[T comparable]() *Trie[T] {
	return &Trie[T]{}
}

func validIP(ip net.IP) bool { return len(ip) == net.IPv4len || len(ip) == net.IPv6len }

func (t *Trie[T]) Insert(ip net.IP, maskSize int, mark T) {
	if !validIP(ip) || maskSize < 0 || maskSize > len(ip)*8 {
		return
	}

	r := t
	bitCount := 0
	for i := range ip {
		for b := byte(128); b != 0 && bitCount < maskSize; b >>= 1 {
			if ip[i]&b != 0 {
				if r.right == nil {
					r.right = NewTrie[T]()
				}
				r = r.right
			} else {
				if r.left == nil {
					r.left = NewTrie[T]()
				}
				r = r.left
			}
			bitCount++
		}
	}

	if !slices.Contains(r.marks, mark) {
		r.marks = append(r.marks, mark)
	}
}

func (t *Trie[T]) Search(ip net.IP) []T {
	if !validIP(ip) {
		return nil
	}

	r := t
	var matched []T

	for i := range ip {
		for b := byte(128); b != 0; b >>= 1 {
			if r == nil {
				return matched
			}

			matched = append(matched, r.marks...)

			if ip[i]&b != 0 {
				r = r.right
			} else {
				r = r.left
			}
		}
	}
	if r != nil {
		matched = append(matched, r.marks...)
	}

	return matched
}

// Lookup performs longest-prefix matching, including /0 at the root. It returns
// the last mark inserted for the matching prefix.
func (t *Trie[T]) Lookup(ip net.IP) (mark T, ok bool) {
	if !validIP(ip) {
		return mark, false
	}

	r := t
	for i := range ip {
		for b := byte(128); b != 0; b >>= 1 {
			if len(r.marks) != 0 {
				mark, ok = r.marks[len(r.marks)-1], true
			}

			if ip[i]&b != 0 {
				r = r.right
			} else {
				r = r.left
			}
			if r == nil {
				return mark, ok
			}
		}
	}
	if len(r.marks) != 0 {
		mark, ok = r.marks[len(r.marks)-1], true
	}

	return mark, ok
}

// Remove deletes mark from the prefix.
func (t *Trie[T]) Remove(ip net.IP, maskSize int, mark T) {
	t.update(ip, maskSize, func(marks []T) []T {
		if index := slices.Index(marks, mark); index != -1 {
			return slices.Delete(marks, index, index+1)
		}
		return marks
	})
}

// update replaces the marks of the prefix, if the trie has it, and drops the
// nodes that no longer lead to any mark.
func (t *Trie[T]) update(ip net.IP, maskSize int, change func([]T) []T) {
	if !validIP(ip) || maskSize < 0 || maskSize > len(ip)*8 {
		return
	}

	var parents [net.IPv6len * 8]*Trie[T]
	r := t
	for bit := range maskSize {
		parents[bit] = r
		if r = *r.child(ip, bit); r == nil {
			return
		}
	}

	if r.marks = change(r.marks); len(r.marks) == 0 {
		r.marks = nil
	}
	for bit := maskSize - 1; bit >= 0 && r.marks == nil && r.left == nil && r.right == nil; bit-- {
		r = parents[bit]
		*r.child(ip, bit) = nil
	}
}

func (t *Trie[T]) child(ip net.IP, bit int) **Trie[T] {
	if ip[bit/8]&(128>>(bit%8)) != 0 {
		return &t.right
	}
	return &t.left
}
