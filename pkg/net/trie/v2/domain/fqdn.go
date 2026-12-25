package domain

import (
	"sync"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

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

func (d *Fqdn[T]) Search(domain netapi.Address) []T {
	return search(d.Root, newReader(domain.Hostname(), d.separate))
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

func NewTrie[T comparable]() *Fqdn[T] {
	return &Fqdn[T]{
		Root:     &trie[T]{Child: map[string]*trie[T]{}},
		separate: '.',
	}
}
