package disk

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"

	"github.com/Asutorufa/yuhaiin/pkg/net/trie/v2/cidr"
)

// The CIDR file holds one path-compressed binary trie per address family. A
// node exists only for a rule or where two rules diverge, and stores its whole
// prefix, so a lookup never needs a record other than the nodes it visits.
//
// Nodes are written children first. The root is therefore the last node, and
// the right child, being the last subtree finished before its parent, is always
// the node just before it. Only the left child needs a link.
//
//	prefix  uint32 for IPv4, 2×uint64 for IPv6
//	left    uint32, or noChild
//	meta    uint32: value, prefix length, and whether there is a right child
const (
	prefixRecordSize4 = 12
	prefixRecordSize6 = 24

	noChild         = ^uint32(0)
	prefixBitsShift = 23
	prefixValueMask = uint32(1)<<prefixBitsShift - 1
	prefixHasRight  = uint32(1) << 31
)

// address is an IP address aligned to the top of 128 bits for both families.
type address struct{ hi, lo uint64 }

func parseAddress(data []byte) address {
	if len(data) == 4 {
		return address{hi: uint64(binary.BigEndian.Uint32(data)) << 32}
	}
	return address{hi: binary.BigEndian.Uint64(data), lo: binary.BigEndian.Uint64(data[8:])}
}

func (a address) commonBits(b address) int {
	if diff := a.hi ^ b.hi; diff != 0 {
		return bits.LeadingZeros64(diff)
	}
	return 64 + bits.LeadingZeros64(a.lo^b.lo)
}

func (a address) bit(i int) bool {
	if i < 64 {
		return a.hi>>(63-i)&1 != 0
	}
	return a.lo>>(127-i)&1 != 0
}

func (a address) masked(length int) address {
	if length < 64 {
		return address{hi: a.hi &^ (^uint64(0) >> length)}
	}
	return address{hi: a.hi, lo: a.lo &^ (^uint64(0) >> (length - 64))}
}

// addPrefix sorts by family, then address, then length, which puts every
// prefix right before the prefixes it contains.
func addPrefix(s *sorter, prefix netip.Prefix, id uint32) error {
	prefix = cidr.NormalizePrefix(prefix)
	start := len(s.arena)
	s.arena = append(s.arena, byte(prefix.Addr().BitLen()/8))
	if prefix.Addr().Is4() {
		data := prefix.Addr().As4()
		s.arena = append(s.arena, data[:]...)
	} else {
		data := prefix.Addr().As16()
		s.arena = append(s.arena, data[:]...)
	}
	s.arena = append(s.arena, byte(prefix.Bits()))
	return s.commit(start, id)
}

type prefixNode struct {
	address address
	length  int
	value   uint32
	left    uint32
	right   bool
}

type prefixWriter struct {
	recordSize int
	records    stream
	count      uint32
	// stack holds the unfinished nodes, each containing the next one.
	stack []prefixNode
}

func (w *prefixWriter) add(spool *spool, next prefixNode) error {
	for len(w.stack) != 0 {
		top := w.stack[len(w.stack)-1]
		common := top.address.commonBits(next.address)
		if common >= top.length {
			break
		}
		w.stack = w.stack[:len(w.stack)-1]
		if len(w.stack) == 0 || w.stack[len(w.stack)-1].length < common {
			w.stack = append(w.stack, prefixNode{address: top.address.masked(common), length: common, left: noChild})
		}
		if err := w.write(spool, top); err != nil {
			return err
		}
	}
	w.stack = append(w.stack, next)
	return nil
}

// write emits a finished node and links it to its parent, the top of the stack.
func (w *prefixWriter) write(spool *spool, n prefixNode) error {
	if w.count == noChild {
		return errors.New("too many CIDR rules for a disk trie")
	}
	meta := n.value | uint32(n.length)<<prefixBitsShift
	if n.right {
		meta |= prefixHasRight
	}
	var buf [prefixRecordSize6]byte
	record := buf[:0]
	if w.recordSize == prefixRecordSize4 {
		record = binary.LittleEndian.AppendUint32(record, uint32(n.address.hi>>32))
	} else {
		record = binary.LittleEndian.AppendUint64(record, n.address.hi)
		record = binary.LittleEndian.AppendUint64(record, n.address.lo)
	}
	record = binary.LittleEndian.AppendUint32(record, n.left)
	record = binary.LittleEndian.AppendUint32(record, meta)

	if len(w.stack) != 0 {
		parent := &w.stack[len(w.stack)-1]
		if n.address.bit(parent.length) {
			parent.right = true
		} else {
			parent.left = w.count
		}
	}
	w.count++
	return w.records.write(spool, record)
}

func (w *prefixWriter) finish(spool *spool) error {
	for len(w.stack) != 0 {
		top := w.stack[len(w.stack)-1]
		w.stack = w.stack[:len(w.stack)-1]
		if err := w.write(spool, top); err != nil {
			return err
		}
	}
	return nil
}

func buildPrefixes(path string, rules *sorter, lists int) (prefixIndex, error) {
	spool, err := newSpool(rules.dir)
	if err != nil {
		return prefixIndex{}, err
	}
	index, err := writePrefixes(path, rules, spool, lists)
	return index, errors.Join(err, spool.close())
}

func writePrefixes(path string, rules *sorter, spool *spool, lists int) (prefixIndex, error) {
	v4 := prefixWriter{recordSize: prefixRecordSize4}
	v6 := prefixWriter{recordSize: prefixRecordSize6}
	sets := newSetWriter(lists, prefixValueMask)
	err := rules.merge(func(key []byte, ids []uint32) error {
		value, err := sets.encode(spool, ids)
		if err != nil {
			return err
		}
		w := &v6
		if key[0] == 4 {
			w = &v4
		}
		return w.add(spool, prefixNode{
			address: parseAddress(key[1 : len(key)-1]),
			length:  int(key[len(key)-1]),
			value:   value,
			left:    noChild,
		})
	})
	if err := errors.Join(err, v4.finish(spool), v6.finish(spool)); err != nil {
		return prefixIndex{}, err
	}
	data, sections, err := mapSections(path, spool, &v4.records, &v6.records, &sets.table)
	if err != nil {
		return prefixIndex{}, err
	}
	return prefixIndex{data: data, v4: sections[0], v6: sections[1], sets: sections[2]}, nil
}

type prefixIndex struct {
	data   []byte
	v4, v6 []byte
	sets   setTable
}

// search appends the values of all prefixes containing addr to hits, from the
// shortest prefix to the longest.
func (p *prefixIndex) search(addr netip.Addr, hits []uint32) []uint32 {
	addr = addr.Unmap()
	records, size, width := p.v6, prefixRecordSize6, 128
	var target address
	switch {
	case addr.Is4():
		records, size, width = p.v4, prefixRecordSize4, 32
		data := addr.As4()
		target = parseAddress(data[:])
	case addr.Is6():
		data := addr.As16()
		target = parseAddress(data[:])
	default:
		return hits
	}

	for i := len(records)/size - 1; i >= 0; {
		record := records[i*size:][:size]
		var prefix address
		if size == prefixRecordSize4 {
			prefix.hi = uint64(binary.LittleEndian.Uint32(record)) << 32
		} else {
			prefix.hi = binary.LittleEndian.Uint64(record)
			prefix.lo = binary.LittleEndian.Uint64(record[8:])
		}
		left := binary.LittleEndian.Uint32(record[size-8:])
		meta := binary.LittleEndian.Uint32(record[size-4:])

		length := int(meta >> prefixBitsShift & 0xff)
		if prefix.commonBits(target) < length {
			return hits
		}
		if value := meta & prefixValueMask; value != 0 {
			hits = append(hits, value)
		}
		switch {
		case length == width:
			return hits
		case target.bit(length):
			if meta&prefixHasRight == 0 {
				return hits
			}
			i--
		default:
			if left == noChild {
				return hits
			}
			i = int(left)
		}
	}
	return hits
}
