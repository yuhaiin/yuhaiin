package domain

import (
	"slices"
)

type trie[T comparable] struct {
	Child map[string]*trie[T] `json:"child"`
	Value []T                 `json:"value"`
}

func (d *trie[T]) child(s string, insert bool) (*trie[T], bool) {
	if insert {
		if d.Child == nil {
			d.Child = make(map[string]*trie[T])
		}
		if d.Child[s] == nil {
			d.Child[s] = &trie[T]{}
		}
	} else {
		if d.Child == nil {
			return nil, false
		}
	}
	r, ok := d.Child[s]
	return r, ok
}

func insert[T comparable](node *trie[T], z *fqdnReader, mark T) {
	for z.hasNext() {
		node, _ = node.child(z.str(), true)
		z.next()
	}

	if !slices.Contains(node.Value, mark) {
		node.Value = append(node.Value, mark)
	}
}

// walk follows domain from its top-level label. It calls visit with the values
// of every wildcard that covers domain, from the least to the most specific,
// except one ending at the returned node. The returned node is the one domain
// ends at, or nil if the trie has no such node.
func walk[T comparable](root *trie[T], domain *fqdnReader, visit func([]T)) *trie[T] {
	r, ok := root.child(domain.str(), false)
	if !ok {
		// A pattern such as "example.*" skips any number of trailing labels.
		root, ok = root.child("*", false)
		if !ok {
			return nil
		}

		for r, ok = root.child(domain.str(), false); !ok; r, ok = root.child(domain.str(), false) {
			if !domain.next() {
				return nil
			}
		}
	}
	root = r

	for domain.next() {
		if r, ok := root.child("*", false); ok {
			visit(r.Value)
		}

		root, ok = root.child(domain.str(), false)
		if !ok {
			return nil
		}
	}

	return root
}

func search[T comparable](root *trie[T], domain *fqdnReader) []T {
	var res []T

	end := walk(root, domain, func(values []T) { res = append(res, values...) })
	if end == nil {
		return res
	}

	res = append(res, end.Value...)
	if r, ok := end.child("*", false); ok {
		res = append(res, r.Value...)
	}

	return res
}

func lookup[T comparable](root *trie[T], domain *fqdnReader) (mark T, ok bool) {
	visit := func(values []T) {
		if len(values) != 0 {
			mark, ok = values[len(values)-1], true
		}
	}

	end := walk(root, domain, visit)
	if end == nil {
		return mark, ok
	}

	if r, ok := end.child("*", false); ok {
		visit(r.Value)
	}
	visit(end.Value)

	return mark, ok
}

func remove[T comparable](node *trie[T], domain *fqdnReader, mark T) {
	nodes := []*trie[T]{node}

	for domain.hasNext() {
		z, ok := node.child(domain.str(), false)
		if !ok {
			return
		}

		node = z
		nodes = append(nodes, node)
		domain.next()
	}

	if index := slices.Index(node.Value, mark); index != -1 {
		node.Value = append(node.Value[:index], node.Value[index+1:]...)
	}

	for i := len(nodes) - 1; i >= 1; i-- {
		parent := nodes[i-1]
		child := nodes[i]
		if len(child.Child) == 0 && len(child.Value) == 0 {
			for k, v := range parent.Child {
				if v == child {
					delete(parent.Child, k)
					break
				}
			}
		} else {
			break
		}
	}
}
