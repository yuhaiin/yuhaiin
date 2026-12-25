package disk

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"slices"
)

const (
	// mergeFanIn bounds the read buffers held during a merge. More runs than
	// this are first combined into longer ones.
	mergeFanIn    = 32
	runBufferSize = 32 << 10
)

// sorter orders (key, list) pairs with bounded memory. Pairs collect in arena
// and entries; a full buffer is sorted and appended to spool as one run.
type sorter struct {
	dir     string
	limit   uint64
	arena   []byte
	entries []entry
	spool   *spool
	runs    []run
}

// entry locates one key in the arena. head holds its first bytes so that most
// comparisons do not have to touch the arena.
type entry struct {
	head     uint64
	off, len uint32
	id       uint32
}

const entrySize = 24

type run struct{ off, size int64 }

// commit records the key that the caller appended to the arena from start on.
func (s *sorter) commit(start int, id uint32) error {
	key := s.arena[start:]
	var head [8]byte
	copy(head[:], key)
	s.entries = append(s.entries, entry{
		head: binary.BigEndian.Uint64(head[:]),
		off:  uint32(start),
		len:  uint32(len(key)),
		id:   id,
	})
	if uint64(len(s.arena))+uint64(len(s.entries))*entrySize < s.limit {
		return nil
	}
	return s.spill()
}

func (s *sorter) sort() {
	slices.SortFunc(s.entries, func(a, b entry) int {
		if a.head != b.head {
			return cmp.Compare(a.head, b.head)
		}
		if c := bytes.Compare(s.key(a), s.key(b)); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})
}

func (s *sorter) key(e entry) []byte { return s.arena[e.off:][:e.len] }

func (s *sorter) spill() error {
	if s.spool == nil {
		var err error
		if s.spool, err = newSpool(s.dir); err != nil {
			return err
		}
	}
	s.sort()
	written, err := s.spool.writeRun(func(w *bufio.Writer) error {
		for i, e := range s.entries {
			if i > 0 && e.id == s.entries[i-1].id && bytes.Equal(s.key(e), s.key(s.entries[i-1])) {
				continue
			}
			if err := writePair(w, s.key(e), e.id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.runs = append(s.runs, written)
	s.arena, s.entries = s.arena[:0], s.entries[:0]
	return nil
}

// merge calls emit once per distinct key in ascending order with the ascending,
// distinct lists attached to it. Both arguments are reused after emit returns.
func (s *sorter) merge(emit func(key []byte, ids []uint32) error) error {
	for len(s.runs) >= mergeFanIn {
		if err := s.combineRuns(); err != nil {
			return err
		}
	}
	// The last partial buffer never needs to reach the disk.
	s.sort()
	cursors := append(s.cursors(s.runs), &cursor{sorter: s})
	return mergeCursors(cursors, emit)
}

// combineRuns replaces every group of mergeFanIn runs with a single run.
func (s *sorter) combineRuns() error {
	combined, err := newSpool(s.dir)
	if err != nil {
		return err
	}
	var runs []run
	for group := range slices.Chunk(s.runs, mergeFanIn) {
		written, err := combined.writeRun(func(w *bufio.Writer) error {
			return mergeCursors(s.cursors(group), func(key []byte, ids []uint32) error {
				for _, id := range ids {
					if err := writePair(w, key, id); err != nil {
						return err
					}
				}
				return nil
			})
		})
		if err != nil {
			return errors.Join(err, combined.close())
		}
		runs = append(runs, written)
	}
	old := s.spool
	s.spool, s.runs = combined, runs
	return old.close()
}

func (s *sorter) cursors(runs []run) []*cursor {
	cursors := make([]*cursor, 0, len(runs)+1)
	for _, r := range runs {
		section := io.NewSectionReader(s.spool.file, r.off, r.size)
		cursors = append(cursors, &cursor{reader: bufio.NewReaderSize(section, runBufferSize)})
	}
	return cursors
}

func (s *sorter) close() error {
	s.arena, s.entries, s.runs = nil, nil, nil
	spool := s.spool
	s.spool = nil
	return spool.close()
}

func writePair(w *bufio.Writer, key []byte, id uint32) error {
	var header [2 * binary.MaxVarintLen32]byte
	n := binary.PutUvarint(header[:], uint64(len(key)))
	n += binary.PutUvarint(header[n:], uint64(id))
	if _, err := w.Write(header[:n]); err != nil {
		return err
	}
	_, err := w.Write(key)
	return err
}

// cursor walks one sorted run, either in the spool or in the sorter's buffer.
type cursor struct {
	reader *bufio.Reader

	sorter *sorter
	next   int

	key []byte
	id  uint32
}

func (c *cursor) advance() (bool, error) {
	if c.reader == nil {
		if c.next == len(c.sorter.entries) {
			return false, nil
		}
		e := c.sorter.entries[c.next]
		c.key, c.id = c.sorter.key(e), e.id
		c.next++
		return true, nil
	}

	size, err := binary.ReadUvarint(c.reader)
	if err == io.EOF {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	id, err := binary.ReadUvarint(c.reader)
	if err != nil {
		return false, noEOF(err)
	}
	c.id = uint32(id)
	c.key = slices.Grow(c.key[:0], int(size))[:size]
	_, err = io.ReadFull(c.reader, c.key)
	return err == nil, noEOF(err)
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (c *cursor) less(other *cursor) bool {
	if order := bytes.Compare(c.key, other.key); order != 0 {
		return order < 0
	}
	return c.id < other.id
}

func mergeCursors(cursors []*cursor, emit func(key []byte, ids []uint32) error) error {
	heap := cursors[:0]
	for _, c := range cursors {
		ok, err := c.advance()
		if err != nil {
			return err
		}
		if ok {
			heap = append(heap, c)
		}
	}
	for i := len(heap)/2 - 1; i >= 0; i-- {
		siftDown(heap, i)
	}

	var key []byte
	var ids []uint32
	for len(heap) != 0 {
		top := heap[0]
		if len(ids) != 0 && !bytes.Equal(top.key, key) {
			if err := emit(key, ids); err != nil {
				return err
			}
			ids = ids[:0]
		}
		if len(ids) == 0 {
			key = append(key[:0], top.key...)
		}
		if len(ids) == 0 || ids[len(ids)-1] != top.id {
			ids = append(ids, top.id)
		}

		ok, err := top.advance()
		if err != nil {
			return err
		}
		if !ok {
			heap[0] = heap[len(heap)-1]
			heap = heap[:len(heap)-1]
		}
		siftDown(heap, 0)
	}
	if len(ids) == 0 {
		return nil
	}
	return emit(key, ids)
}

func siftDown(heap []*cursor, i int) {
	for {
		child := 2*i + 1
		if child >= len(heap) {
			return
		}
		if right := child + 1; right < len(heap) && heap[right].less(heap[child]) {
			child = right
		}
		if !heap[child].less(heap[i]) {
			return
		}
		heap[i], heap[child] = heap[child], heap[i]
		i = child
	}
}
