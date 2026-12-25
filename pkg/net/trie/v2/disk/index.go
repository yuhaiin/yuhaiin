// Package disk builds a read-only index of domain and CIDR rules that lives in
// memory-mapped files instead of the Go heap.
//
// The index is ephemeral: a [Builder] collects rules into a directory owned by
// the caller, [Builder.Build] turns them into one domain file and one CIDR file,
// and the resulting [Index] answers queries until it is closed. Nothing is
// reopened by a later process, so the files carry no header or version, are not
// synced, and are only meaningful together with the Index that wrote them.
//
// Building is an external merge sort. Rules are sorted in a bounded buffer,
// spilled as runs, and merged once into the final layout, so neither the rule
// set nor the finished trie is ever held in the heap.
package disk

import (
	"errors"
	"iter"
	"net/netip"
	"path/filepath"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	trie "github.com/Asutorufa/yuhaiin/pkg/net/trie/v2"
)

// DefaultMemoryLimit is the approximate size of each sort buffer. Domain and
// CIDR rules are buffered separately.
const DefaultMemoryLimit = 2 << 20

var errBuilderClosed = errors.New("disk trie builder is closed")

// Option configures a [Builder].
type Option func(*Builder)

// WithMemoryLimit changes the approximate size in bytes of each sort buffer.
func WithMemoryLimit(limit uint32) Option {
	return func(b *Builder) {
		b.domains.limit, b.prefixes.limit = uint64(limit), uint64(limit)
	}
}

// Builder collects rules for one [Index]. It is not safe for concurrent use.
type Builder struct {
	dir      string
	names    []string
	ids      map[string]uint32
	domains  sorter
	prefixes sorter
	closed   bool
}

// NewBuilder returns a Builder that keeps its files in dir, which must exist.
// The caller removes dir after closing the Builder and the Index.
func NewBuilder(dir string, opts ...Option) *Builder {
	b := &Builder{
		dir:      dir,
		ids:      make(map[string]uint32),
		domains:  sorter{dir: dir, limit: DefaultMemoryLimit},
		prefixes: sorter{dir: dir, limit: DefaultMemoryLimit},
	}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// Batch adds every rule with the name of the list it belongs to. A rule is an
// IP prefix, an IP address, or a domain pattern.
func (b *Builder) Batch(rules iter.Seq2[string, string]) error {
	if b.closed {
		return errBuilderClosed
	}
	for rule, list := range rules {
		if rule == "" {
			continue
		}
		var err error
		if prefix, ok := trie.ParsePrefix(rule); ok {
			err = addPrefix(&b.prefixes, prefix, b.id(list))
		} else {
			err = addDomain(&b.domains, rule, b.id(list))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// id numbers lists in the order they are first seen, which is also the order
// in which Search reports lists attached to the same rule.
func (b *Builder) id(list string) uint32 {
	if last := len(b.names) - 1; last >= 0 && b.names[last] == list {
		return uint32(last)
	}
	id, ok := b.ids[list]
	if !ok {
		id = uint32(len(b.names))
		b.ids[list] = id
		b.names = append(b.names, list)
	}
	return id
}

// Build writes the index files and closes the Builder, even on failure.
func (b *Builder) Build() (*Index, error) {
	if b.closed {
		return nil, errBuilderClosed
	}
	index := &Index{names: b.names}
	if err := errors.Join(b.write(index), b.Close()); err != nil {
		return nil, errors.Join(err, index.Close())
	}
	return index, nil
}

func (b *Builder) write(index *Index) (err error) {
	index.domains, err = buildDomains(filepath.Join(b.dir, "domain.idx"), &b.domains, len(b.names))
	if err != nil {
		return err
	}
	// Release the domain buffer before the CIDR merge allocates its own.
	if err := b.domains.close(); err != nil {
		return err
	}
	index.prefixes, err = buildPrefixes(filepath.Join(b.dir, "cidr.idx"), &b.prefixes, len(b.names))
	return err
}

// Close discards all collected rules. It may be called more than once.
func (b *Builder) Close() error {
	b.closed = true
	return errors.Join(b.domains.close(), b.prefixes.close())
}

// Index is an immutable rule index. The zero value is an empty index.
//
// Searches take no locks and may run concurrently, but the caller must not call
// Close while one is running. Returned slices are shared: they must not be
// modified, and they stay valid after Close.
type Index struct {
	names    []string
	domains  domainIndex
	prefixes prefixIndex
}

// SearchFqdn returns the lists matching the domain or IP address in addr. It
// never resolves a domain.
func (x *Index) SearchFqdn(addr netapi.Address) []string {
	if addr.IsFqdn() {
		return x.SearchDomain(addr.Hostname())
	}
	return x.SearchAddr(addr.(netapi.IPAddress).AddrPort().Addr())
}

// SearchDomain returns the lists whose patterns match domain.
func (x *Index) SearchDomain(domain string) []string {
	var buf [16]uint32
	return x.domains.sets.names(x.names, x.domains.search(domain, buf[:0]))
}

// SearchAddr returns the lists whose prefixes contain addr, from the least to
// the most specific prefix.
func (x *Index) SearchAddr(addr netip.Addr) []string {
	var buf [16]uint32
	return x.prefixes.sets.names(x.names, x.prefixes.search(addr, buf[:0]))
}

// Close unmaps the index files without removing them.
func (x *Index) Close() error {
	err := errors.Join(unmap(x.domains.data), unmap(x.prefixes.data))
	x.domains, x.prefixes = domainIndex{}, prefixIndex{}
	return err
}
