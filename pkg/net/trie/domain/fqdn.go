package domain

import (
	"iter"
	"sync"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type Trie[T comparable] interface {
	Insert(domain string, mark T)
	Batch(iter iter.Seq2[string, T]) error
	Search(domain netapi.Address) []T
	SearchString(domain string) []T
	Remove(domain string, mark T)
	Clear() error
	Close() error
}

type Fqdn[T comparable] struct {
	Root     *trie[T] `json:"root"`
	separate byte
	mu       sync.Mutex
}

func (d *Fqdn[T]) Insert(domain string, mark T) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(domain) == 0 {
		return
	}

	r := newReader(domain, d.separate)
	insert(d.Root, r, mark)
}

func (d *Fqdn[T]) Batch(iter iter.Seq2[string, T]) error {
	for k, v := range iter {
		d.Insert(k, v)
	}
	return nil
}

func (d *Fqdn[T]) Search(domain netapi.Address) []T {
	return search(d.Root, newReader(domain.Hostname(), d.separate))
}

func (d *Fqdn[T]) SearchString(domain string) []T {
	return search(d.Root, newReader(domain, d.separate))
}

// Lookup returns the last mark inserted for the most specific pattern that
// matches domain. An exact name is more specific than a wildcard that also
// covers it.
func (d *Fqdn[T]) Lookup(domain string) (mark T, ok bool) {
	return lookup(d.Root, newReader(domain, d.separate))
}

func (d *Fqdn[T]) Remove(domain string, mark T) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(domain) == 0 {
		return
	}

	r := newReader(domain, d.separate)
	remove(d.Root, r, mark)
}

func (d *Fqdn[T]) Clear() error {
	d.Root = &trie[T]{Child: map[string]*trie[T]{}}
	return nil
}

func (d *Fqdn[T]) SetSeparate(b byte) {
	d.separate = b
}

func (d *Fqdn[T]) Close() error {
	return nil
}

func NewTrie[T comparable]() *Fqdn[T] {
	return &Fqdn[T]{
		Root:     &trie[T]{Child: map[string]*trie[T]{}},
		separate: '.',
	}
}
