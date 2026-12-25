package disk

import (
	"encoding/binary"
	"fmt"
	"slices"
)

// Every trie node stores the lists attached to it as one small integer: zero
// for none, 1+id for a single list, and anything above the number of lists for
// an offset into a table of longer sets.

// setCacheBytes bounds the build-time deduplication of sets. Overflowing it
// only makes the table repeat some sets.
const setCacheBytes = 256 << 10

type setWriter struct {
	lists  uint64
	limit  uint64
	words  uint64
	table  stream
	cache  map[string]uint32
	cached int
	buf    []byte
}

func newSetWriter(lists int, limit uint32) setWriter {
	return setWriter{lists: uint64(lists), limit: uint64(limit), cache: make(map[string]uint32)}
}

func (w *setWriter) encode(spool *spool, ids []uint32) (uint32, error) {
	if len(ids) == 1 {
		return w.check(uint64(ids[0]) + 1)
	}

	w.buf = binary.LittleEndian.AppendUint32(w.buf[:0], uint32(len(ids)))
	for _, id := range ids {
		w.buf = binary.LittleEndian.AppendUint32(w.buf, id)
	}
	if value, ok := w.cache[string(w.buf)]; ok {
		return value, nil
	}
	value, err := w.check(w.lists + 1 + w.words)
	if err != nil {
		return 0, err
	}
	if err := w.table.write(spool, w.buf); err != nil {
		return 0, err
	}
	w.words += uint64(len(ids)) + 1
	if w.cached+len(w.buf) > setCacheBytes {
		clear(w.cache)
		w.cached = 0
	}
	w.cache[string(w.buf)] = value
	w.cached += len(w.buf)
	return value, nil
}

func (w *setWriter) check(value uint64) (uint32, error) {
	if value > w.limit {
		return 0, fmt.Errorf("disk trie cannot encode more than %d list sets", w.limit)
	}
	return uint32(value), nil
}

// setTable is the mapped table of sets with more than one list.
type setTable []byte

// names returns the distinct list names of all values in order. Matching a
// single list, by far the most common result, does not allocate.
func (t setTable) names(lists []string, values []uint32) []string {
	if len(values) == 0 {
		return nil
	}
	if first := values[0]; int(first) <= len(lists) &&
		!slices.ContainsFunc(values[1:], func(value uint32) bool { return value != first }) {
		return lists[first-1 : first : first]
	}

	result := make([]string, 0, 2*len(values))
	add := func(id uint32) {
		if name := lists[id]; !slices.Contains(result, name) {
			result = append(result, name)
		}
	}
	for _, value := range values {
		if int(value) <= len(lists) {
			add(value - 1)
			continue
		}
		set := t[(int(value)-len(lists)-1)*4:]
		for i := range int(binary.LittleEndian.Uint32(set)) {
			add(binary.LittleEndian.Uint32(set[4+4*i:]))
		}
	}
	return result
}
