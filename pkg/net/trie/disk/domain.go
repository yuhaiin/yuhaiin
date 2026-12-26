package disk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"strings"
)

// The domain file stores the trie one depth at a time. Rules arrive sorted, so
// appending each new node to its own level leaves the children of any node next
// to each other in the level below, in label order:
//
//	level 0:  cn     com            net
//	level 1:  [qq]   [* example]    []
//
// A record needs neither a label length nor a child count, because both end
// where those of the following record start. One extra record closes a level.
//
//	label  uint32  offset into the level's labels
//	child  uint32  index of the first child in the next level
//	value  uint32  lists on this node, and whether it has a "*" child
const (
	domainRecordSize = 12
	domainWildcard   = uint32(1) << 31
	domainValueMask  = domainWildcard - 1
)

// Sort keys are the labels from the top-level domain down, joined by
// labelEnd. Being the smallest byte, it keeps every subtree contiguous even
// when a label contains bytes below '.'. A "*" label is stored as wildcardLabel
// so that it sorts first, or second after an empty label.
const (
	labelEnd      = 0
	wildcardLabel = 1
)

func addDomain(s *sorter, domain string, id uint32) error {
	// Control bytes cannot occur in a host name and are reserved above.
	if strings.IndexByte(domain, labelEnd) >= 0 || strings.IndexByte(domain, wildcardLabel) >= 0 {
		return nil
	}
	start := len(s.arena)
	for end := len(domain); ; {
		dot := strings.LastIndexByte(domain[:end], '.')
		if label := domain[dot+1 : end]; label == "*" {
			s.arena = append(s.arena, wildcardLabel)
		} else {
			s.arena = append(s.arena, label...)
		}
		if dot < 0 {
			break
		}
		s.arena = append(s.arena, labelEnd)
		end = dot
	}
	return s.commit(start, id)
}

// sharedLabels returns how many leading labels key has in common with the
// smaller key previous, and the offset of the first label that differs.
func sharedLabels(previous, key []byte) (count, offset int) {
	for i := range key {
		if i == len(previous) {
			if key[i] == labelEnd {
				return count + 1, i + 1
			}
			break
		}
		if key[i] != previous[i] {
			break
		}
		if key[i] == labelEnd {
			count, offset = count+1, i+1
		}
	}
	return count, offset
}

type domainWriter struct {
	spool  *spool
	levels []*domainLevelWriter
	root   domainNode
}

type domainLevelWriter struct {
	records, labels stream
	count           uint32
	// The newest node of a level is complete once a later key leaves it.
	open                bool
	label, child, value uint32
}

func (l *domainLevelWriter) writeRecord(spool *spool, label, child, value uint32) error {
	var record [domainRecordSize]byte
	binary.LittleEndian.PutUint32(record[0:], label)
	binary.LittleEndian.PutUint32(record[4:], child)
	binary.LittleEndian.PutUint32(record[8:], value)
	return l.records.write(spool, record[:])
}

func (w *domainWriter) level(depth int) *domainLevelWriter {
	if depth == len(w.levels) {
		w.levels = append(w.levels, new(domainLevelWriter))
	}
	return w.levels[depth]
}

func (w *domainWriter) push(depth int, label []byte) error {
	level := w.level(depth)
	offset := level.labels.size()
	if level.count == math.MaxUint32 || offset+int64(len(label)) > math.MaxUint32 {
		return errors.New("too many domain rules for a disk trie")
	}
	level.open = true
	level.label, level.child, level.value = uint32(offset), 0, 0
	if depth+1 < len(w.levels) {
		level.child = w.levels[depth+1].count
	}
	level.count++
	if len(label) == 1 && label[0] == wildcardLabel {
		if depth == 0 {
			w.root.value |= domainWildcard
		} else {
			w.levels[depth-1].value |= domainWildcard
		}
	}
	return level.labels.write(w.spool, label)
}

// closeFrom writes out the open nodes at depth and below.
func (w *domainWriter) closeFrom(depth int) error {
	for _, level := range w.levels[min(depth, len(w.levels)):] {
		if !level.open {
			break
		}
		if err := level.writeRecord(w.spool, level.label, level.child, level.value); err != nil {
			return err
		}
		level.open = false
	}
	return nil
}

func buildDomains(path string, rules *sorter, lists int) (domainIndex, error) {
	spool, err := newSpool(rules.dir)
	if err != nil {
		return domainIndex{}, err
	}
	index, err := writeDomains(path, rules, spool, lists)
	return index, errors.Join(err, spool.close())
}

func writeDomains(path string, rules *sorter, spool *spool, lists int) (domainIndex, error) {
	w := &domainWriter{spool: spool}
	sets := newSetWriter(lists, domainValueMask)
	var previous []byte
	first := true
	err := rules.merge(func(key []byte, ids []uint32) error {
		depth, offset := 0, 0
		if !first {
			depth, offset = sharedLabels(previous, key)
		}
		first = false
		if err := w.closeFrom(depth); err != nil {
			return err
		}
		for rest := key[offset:]; ; depth++ {
			end := bytes.IndexByte(rest, labelEnd)
			if end < 0 {
				if err := w.push(depth, rest); err != nil {
					return err
				}
				break
			}
			if err := w.push(depth, rest[:end]); err != nil {
				return err
			}
			rest = rest[end+1:]
		}
		previous = append(previous[:0], key...)
		value, err := sets.encode(spool, ids)
		w.levels[depth].value |= value
		return err
	})
	if err != nil {
		return domainIndex{}, err
	}
	if err := w.closeFrom(0); err != nil {
		return domainIndex{}, err
	}

	streams := make([]*stream, 0, 2*len(w.levels)+1)
	for depth, level := range w.levels {
		var children uint32
		if depth+1 < len(w.levels) {
			children = w.levels[depth+1].count
		}
		if err := level.writeRecord(spool, uint32(level.labels.size()), children, 0); err != nil {
			return domainIndex{}, err
		}
		streams = append(streams, &level.records, &level.labels)
	}
	data, sections, err := mapSections(path, spool, append(streams, &sets.table)...)
	if err != nil {
		return domainIndex{}, err
	}

	index := domainIndex{data: data, root: w.root, levels: make([]domainLevel, len(w.levels))}
	for depth := range index.levels {
		index.levels[depth] = domainLevel{records: sections[2*depth], labels: sections[2*depth+1]}
	}
	index.sets = sections[len(sections)-1]
	if len(w.levels) != 0 {
		index.root.last = w.levels[0].count
	}
	return index, nil
}

type domainIndex struct {
	data   []byte
	levels []domainLevel
	root   domainNode
	sets   setTable
}

type domainLevel struct{ records, labels []byte }

// domainNode is a decoded record. Its children are first to last in level.
type domainNode struct {
	level       int
	first, last uint32
	value       uint32
}

func (l *domainLevel) label(i uint32) []byte {
	record := l.records[int(i)*domainRecordSize:][:2*domainRecordSize]
	return l.labels[binary.LittleEndian.Uint32(record):binary.LittleEndian.Uint32(record[domainRecordSize:])]
}

func (d *domainIndex) node(level int, i uint32) domainNode {
	record := d.levels[level].records[int(i)*domainRecordSize:][:2*domainRecordSize]
	return domainNode{
		level: level + 1,
		first: binary.LittleEndian.Uint32(record[4:]),
		last:  binary.LittleEndian.Uint32(record[domainRecordSize+4:]),
		value: binary.LittleEndian.Uint32(record[8:]),
	}
}

func (d *domainIndex) wildcard(n domainNode) (domainNode, bool) {
	if n.value&domainWildcard == 0 {
		return domainNode{}, false
	}
	i := n.first
	if len(d.levels[n.level].label(i)) == 0 {
		i++
	}
	return d.node(n.level, i), true
}

func (d *domainIndex) child(n domainNode, label string) (domainNode, bool) {
	if n.first == n.last {
		return domainNode{}, false
	}
	if label == "*" {
		return d.wildcard(n)
	}
	level := &d.levels[n.level]
	low, high := n.first, n.last
	for low < high {
		middle := low + (high-low)/2
		if string(level.label(middle)) < label {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low == n.last || string(level.label(low)) != label {
		return domainNode{}, false
	}
	return d.node(n.level, low), true
}

// search appends the values of all patterns matching domain to hits. It follows
// the in-memory domain trie: "*.example.com" matches example.com and every name
// below it, and a leading "*" is tried only when the top-level domain has no
// node of its own, in which case it stands for any number of trailing labels.
func (d *domainIndex) search(domain string, hits []uint32) []uint32 {
	if domain == "" {
		return hits
	}
	dot := strings.LastIndexByte(domain, '.')
	label := domain[dot+1:]
	node, ok := d.child(d.root, label)
	if !ok {
		any, found := d.wildcard(d.root)
		if !found {
			return hits
		}
		for {
			if node, ok = d.child(any, label); ok {
				break
			}
			if dot < 0 {
				return hits
			}
			end := dot
			dot = strings.LastIndexByte(domain[:end], '.')
			label = domain[dot+1 : end]
		}
	}

	for dot >= 0 {
		hits = d.appendWildcard(hits, node)
		end := dot
		dot = strings.LastIndexByte(domain[:end], '.')
		if node, ok = d.child(node, domain[dot+1:end]); !ok {
			return hits
		}
	}
	return d.appendWildcard(appendValue(hits, node), node)
}

func (d *domainIndex) appendWildcard(hits []uint32, n domainNode) []uint32 {
	if wildcard, ok := d.wildcard(n); ok {
		return appendValue(hits, wildcard)
	}
	return hits
}

func appendValue(hits []uint32, n domainNode) []uint32 {
	if value := n.value & domainValueMask; value != 0 {
		return append(hits, value)
	}
	return hits
}
