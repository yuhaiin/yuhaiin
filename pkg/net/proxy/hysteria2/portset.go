package hysteria2

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type portRange struct{ Start, End uint16 }
type portRanges []portRange
type hopInterval struct{ Min, Max time.Duration }

// parseHopPorts returns validated, normalized inclusive ranges.
func parseHopPorts(s string) (portRanges, error) {
	if s == "" {
		return nil, fmt.Errorf("hysteria2: empty hopping ports")
	}
	var result portRanges
	for part := range strings.SplitSeq(s, ",") {
		values := strings.Split(part, "-")
		if len(values) > 2 {
			return nil, fmt.Errorf("hysteria2: invalid port range %q", part)
		}
		start, err := strconv.ParseUint(values[0], 10, 16)
		if err != nil || start == 0 {
			return nil, fmt.Errorf("hysteria2: invalid port %q", values[0])
		}
		end := start
		if len(values) == 2 {
			end, err = strconv.ParseUint(values[1], 10, 16)
			if err != nil || end == 0 {
				return nil, fmt.Errorf("hysteria2: invalid port %q", values[1])
			}
		}
		if end < start {
			start, end = end, start
		}
		result = append(result, portRange{uint16(start), uint16(end)})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Start < result[j].Start })
	merged := result[:0]
	for _, r := range result {
		if len(merged) > 0 && uint32(r.Start) <= uint32(merged[len(merged)-1].End)+1 {
			if r.End > merged[len(merged)-1].End {
				merged[len(merged)-1].End = r.End
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged, nil
}

func (r portRanges) Ports() []uint16 {
	n := 0
	for _, v := range r {
		n += int(v.End) - int(v.Start) + 1
	}
	p := make([]uint16, 0, n)
	for _, v := range r {
		for i := uint32(v.Start); i <= uint32(v.End); i++ {
			p = append(p, uint16(i))
		}
	}
	return p
}

func (r portRanges) contains(port uint16) bool {
	for _, v := range r {
		if port >= v.Start && port <= v.End {
			return true
		}
	}
	return false
}

// random returns a uniformly sampled port other than exclude, without
// materializing the set. It reports false if there is no such port. Zero is
// never a member, so it excludes nothing.
func (r portRanges) random(intn func(int) int, exclude uint16) (uint16, bool) {
	n := 0
	for _, v := range r {
		n += int(v.End) - int(v.Start) + 1
	}
	excluded := r.contains(exclude)
	if excluded {
		n--
	}
	if n <= 0 {
		return 0, false
	}
	i := intn(n)
	for _, v := range r {
		size := int(v.End) - int(v.Start) + 1
		skip := excluded && exclude >= v.Start && exclude <= v.End
		if skip {
			size--
		}
		if i < size {
			port := int(v.Start) + i
			if skip && port >= int(exclude) {
				port++
			}
			return uint16(port), true
		}
		i -= size
	}
	panic("unreachable")
}
