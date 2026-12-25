package disk

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	trie "github.com/Asutorufa/yuhaiin/pkg/net/trie/v2"
)

type rule struct{ pattern, list string }

func sequence(rules []rule) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, r := range rules {
			if !yield(r.pattern, r.list) {
				return
			}
		}
	}
}

func build(t testing.TB, rules []rule, opts ...Option) *Index {
	t.Helper()
	builder := NewBuilder(t.TempDir(), opts...)
	if err := builder.Batch(sequence(rules)); err != nil {
		t.Fatal(err)
	}
	index, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := index.Close(); err != nil {
			t.Error(err)
		}
	})
	return index
}

func unique(values []string) []string {
	var result []string
	for _, value := range values {
		if !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	return result
}

// The in-memory trie defines the matching semantics. Memory limits range from
// one run per rule, which needs several merge passes, to no spilling at all.
func TestMatchesMemoryTrie(t *testing.T) {
	labels := []string{"a", "a-b", "a!", "b", "c", "*", "", "ab"}
	for _, limit := range []uint32{1, 512, 16 << 10, DefaultMemoryLimit} {
		for _, lists := range []int{1, 5, 100} {
			t.Run(fmt.Sprintf("limit=%d/lists=%d", limit, lists), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(uint64(limit), uint64(lists)))
				randomAddr := func() netip.Addr {
					data := [16]byte{0x20, 1, 0xd, 0xb8, byte(rng.IntN(4)), byte(rng.IntN(256))}
					data[15] = byte(rng.IntN(256))
					addr := netip.AddrFrom16(data)
					switch rng.IntN(5) {
					case 0:
						return netip.AddrFrom4([4]byte{10, byte(rng.IntN(4)), byte(rng.IntN(256)), byte(rng.IntN(256))})
					case 1:
						return netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 10, 13: byte(rng.IntN(4)), 15: byte(rng.IntN(256))})
					}
					return addr
				}

				var rules []rule
				var queries []netapi.Address
				query := func(host string) {
					addr, err := netapi.ParseAddressPort("tcp", host, 443)
					if err != nil {
						t.Fatal(err)
					}
					queries = append(queries, addr)
				}
				// Rules of one list arrive together, as they do from route lists.
				for list := range lists {
					for range 1200 / lists {
						name := fmt.Sprintf("list%d", list)
						if rng.IntN(2) == 0 {
							addr := randomAddr()
							prefix := netip.PrefixFrom(addr, rng.IntN(addr.BitLen()+1))
							rules = append(rules, rule{prefix.String(), name}, rule{randomAddr().String(), name})
							query(addr.String())
							query(randomAddr().String())
							continue
						}
						parts := make([]string, 1+rng.IntN(5))
						for i := range parts {
							parts[i] = labels[rng.IntN(len(labels))]
						}
						pattern := strings.Join(parts, ".")
						rules = append(rules, rule{pattern, name})
						for _, replacement := range []string{"a", "zz", "a.b", "*"} {
							if host := strings.ReplaceAll(pattern, "*", replacement); host != "" {
								queries = append(queries, netapi.DomainAddr{HostnameX: host})
							}
						}
					}
				}

				memory := trie.NewTrie[string]()
				if err := memory.Batch(sequence(rules)); err != nil {
					t.Fatal(err)
				}
				index := build(t, rules, WithMemoryLimit(limit))
				matched := 0
				for _, addr := range queries {
					got, want := index.SearchFqdn(addr), unique(memory.SearchFqdn(addr))
					if !slices.Equal(got, want) {
						t.Fatalf("Search(%q) = %v, want %v", addr.Hostname(), got, want)
					}
					if len(got) != 0 {
						matched++
					}
				}
				if matched < len(queries)/10 {
					t.Fatalf("only %d of %d queries matched", matched, len(queries))
				}
			})
		}
	}
}

func TestWildcardPatterns(t *testing.T) {
	index := build(t, []rule{
		{"*.baidu.com", "sub_baidu_test"},
		{"www.baidu.com", "test_baidu"},
		{"last.baidu.*", "test_last_baidu"},
		{"*.baidu.*", "last_sub_baidu_test"},
		{"spo.baidu.com", "test_no_sub_baidu"},
		{"www.google.com", "test_google"},
		{"163.com", "163"},
		{"*.google.com", "google"},
		{"*.dl.google.com", "google_dl"},
		{"api.sec.miui.*", "ad_miui"},
		{"*.miui.com", "miui"},
		{"*.x.*", "x_all"},
		{"*.x.com", "x_com"},
		{"www.x.*", "www_x"},
	}, WithMemoryLimit(1))
	for _, test := range []struct{ domain, list string }{
		{"www.baidu.com", "test_baidu"},
		{"spo.baidu.com", "test_no_sub_baidu"},
		{"last.baidu.com.cn", "test_last_baidu"},
		{"test.baidu.com", "sub_baidu_test"},
		{"www.baidu.cn", "last_sub_baidu_test"},
		{"www.google.com", "test_google"},
		{"www.google.cn", ""},
		{"163.com", "163"},
		{"www.x.google.com", "google"},
		{"dl.google.com", "google_dl"},
		{"api.sec.miui.com", "miui"},
		{"a.x.x.net", "x_all"},
		{"a.x.com", "x_com"},
		{"www.x.z", "www_x"},
	} {
		got := index.SearchDomain(test.domain)
		if test.list == "" && len(got) != 0 || test.list != "" && !slices.Contains(got, test.list) {
			t.Errorf("Search(%q) = %v, want %q", test.domain, got, test.list)
		}
	}
}

func TestUnusualDomains(t *testing.T) {
	deep := strings.Repeat("a.", 5000) + "com"
	long := strings.Repeat("x", 100_000) + ".com"
	index := build(t, []rule{
		{"", "none"}, {"nul\x00.com", "none"}, {"one\x01.com", "none"}, {"\x01.com", "none"},
		{deep, "deep"}, {long, "long"}, {"..", "dots"},
	}, WithMemoryLimit(1))
	for host, want := range map[string][]string{
		"": nil, "nul\x00.com": nil, "one\x01.com": nil, "\x01.com": nil, "any.com": nil,
		deep: {"deep"}, "a." + deep: nil, long: {"long"}, "..": {"dots"}, ".": nil,
	} {
		if got := index.SearchDomain(host); !slices.Equal(got, want) {
			t.Errorf("Search(%.20q) = %v, want %v", host, got, want)
		}
	}
}

func TestPrefixBoundaries(t *testing.T) {
	for _, base := range []netip.Addr{
		netip.MustParseAddr("10.93.201.75"),
		netip.MustParseAddr("2001:db8:1234:5678:9abc:def0:1357:2468"),
	} {
		for bits := range base.BitLen() + 1 {
			index := build(t, []rule{{netip.PrefixFrom(base, bits).String(), "prefix"}})
			if got := index.SearchAddr(base); !slices.Equal(got, []string{"prefix"}) {
				t.Fatalf("%s/%d does not match itself: %v", base, bits, got)
			}
			for bit := range base.BitLen() {
				data := bytes.Clone(base.AsSlice())
				data[bit/8] ^= 1 << (7 - bit%8)
				addr, _ := netip.AddrFromSlice(data)
				if got := index.SearchAddr(addr); (len(got) != 0) != (bit >= bits) {
					t.Fatalf("%s/%d with bit %d flipped = %v", base, bits, bit, got)
				}
			}
		}
	}
}

func TestPrefixResultOrderAndFamilies(t *testing.T) {
	index := build(t, []rule{
		{"10.1.0.0/16", "subnet"}, {"10.1.2.3", "host"}, {"10.0.0.0/8", "network"}, {"::/0", "v6"},
		{"::ffff:198.51.100.0/120", "mapped"},
	})
	for host, want := range map[string][]string{
		"10.1.2.3": {"network", "subnet", "host"}, "::ffff:10.1.2.3": {"network", "subnet", "host"},
		"10.2.0.0": {"network"}, "a00::1": {"v6"}, "198.51.100.42": {"mapped"}, "192.0.2.1": nil,
	} {
		if got := index.SearchAddr(netip.MustParseAddr(host)); !slices.Equal(got, want) {
			t.Errorf("Search(%s) = %v, want %v", host, got, want)
		}
	}
	if got := index.SearchAddr(netip.Addr{}); got != nil {
		t.Errorf("Search of an invalid address = %v", got)
	}
}

// Every rule carries its own pair of lists, which overflows the set cache.
func TestManyDistinctSets(t *testing.T) {
	const count = 20_000
	var rules []rule
	for i := range count {
		for _, list := range []int{i / 200, 1000 + i%200} {
			rules = append(rules,
				rule{fmt.Sprintf("host%d.example.com", i), fmt.Sprint(list)},
				rule{netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String(), fmt.Sprint(list)})
		}
	}
	index := build(t, rules, WithMemoryLimit(64<<10))
	for i := range count {
		want := []string{fmt.Sprint(i / 200), fmt.Sprint(1000 + i%200)}
		slices.Sort(want)
		for _, got := range [][]string{
			index.SearchDomain(fmt.Sprintf("host%d.example.com", i)),
			index.SearchAddr(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})),
		} {
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Fatalf("rule %d = %v, want %v", i, got, want)
			}
		}
	}
}

func TestBufferStaysWithinMemoryLimit(t *testing.T) {
	const limit = 32 << 10
	builder := NewBuilder(t.TempDir(), WithMemoryLimit(limit))
	err := builder.Batch(func(yield func(string, string) bool) {
		for i := range 100_000 {
			pattern := fmt.Sprintf("host%d.example.com", i)
			if i%2 == 0 {
				pattern = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()
			}
			if !yield(pattern, "list") {
				return
			}
			for _, s := range []*sorter{&builder.domains, &builder.prefixes} {
				// append may round a growing buffer up to twice its content.
				if used := cap(s.arena) + cap(s.entries)*entrySize; used > 2*limit {
					t.Errorf("rule %d: buffer holds %d bytes, limit is %d", i, used, limit)
					return
				}
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(builder.domains.runs) < mergeFanIn {
		t.Fatalf("only %d runs; the test no longer covers multi-pass merging", len(builder.domains.runs))
	}
	index, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	defer index.Close()
	if got := index.SearchDomain("host99999.example.com"); !slices.Equal(got, []string{"list"}) {
		t.Fatalf("Search = %v", got)
	}
}

func TestLifecycle(t *testing.T) {
	dir := t.TempDir()
	builder := NewBuilder(dir, WithMemoryLimit(1))
	if err := builder.Batch(sequence([]rule{{"example.com", "a"}, {"example.com", "b"}, {"10.0.0.0/8", "a"}})); err != nil {
		t.Fatal(err)
	}
	index, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != "cidr.idx" || entries[1].Name() != "domain.idx" {
		t.Fatalf("files after Build = %v", entries)
	}
	if err := builder.Batch(sequence(nil)); !errors.Is(err, errBuilderClosed) {
		t.Fatalf("Batch after Build = %v", err)
	}
	if _, err := builder.Build(); !errors.Is(err, errBuilderClosed) {
		t.Fatalf("second Build = %v", err)
	}

	domains, prefixes := index.SearchDomain("example.com"), index.SearchAddr(netip.MustParseAddr("10.0.0.1"))
	for range 2 {
		if err := index.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(domains, []string{"a", "b"}) || !slices.Equal(prefixes, []string{"a"}) {
		t.Fatalf("results after Close = %v, %v", domains, prefixes)
	}
	if got := index.SearchDomain("example.com"); got != nil {
		t.Fatalf("Search after Close = %v", got)
	}
	// Windows only allows this once every view is gone.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyIndex(t *testing.T) {
	for _, index := range []*Index{new(Index), build(t, nil)} {
		if index.SearchDomain("example.com") != nil || index.SearchAddr(netip.MustParseAddr("::1")) != nil {
			t.Fatal("empty index matched")
		}
	}
}

func TestDiscardedBuilderRemovesItsFiles(t *testing.T) {
	dir := t.TempDir()
	builder := NewBuilder(dir, WithMemoryLimit(1))
	if err := builder.Batch(sequence([]rule{{"example.com", "a"}, {"::1", "a"}})); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := builder.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("files after Close = %v, %v", entries, err)
	}
}

func TestWriteFailuresAreReported(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for _, pattern := range []string{"example.com", "10.0.0.0/8"} {
		builder := NewBuilder(missing, WithMemoryLimit(1))
		if err := builder.Batch(sequence([]rule{{pattern, "a"}})); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Batch(%s) = %v", pattern, err)
		}
		builder = NewBuilder(missing)
		if err := builder.Batch(sequence([]rule{{pattern, "a"}})); err != nil {
			t.Fatal(err)
		}
		if index, err := builder.Build(); index != nil || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Build(%s) = %v, %v", pattern, index, err)
		}
	}
}

func TestSingleListSearchDoesNotAllocate(t *testing.T) {
	index := build(t, []rule{{"*.example.com", "a"}, {"www.example.com", "a"}, {"10.0.0.0/8", "a"}, {"10.0.0.1", "a"}, {"x.com", "b"}})
	domain := netapi.Address(netapi.DomainAddr{HostnameX: "www.example.com"})
	addr := netapi.ParseNetipAddr("tcp", netip.MustParseAddr("10.0.0.1"), 443)
	for _, query := range []netapi.Address{domain, addr} {
		if got := index.SearchFqdn(query); !slices.Equal(got, []string{"a"}) {
			t.Fatalf("Search(%s) = %v", query, got)
		}
		if allocs := testing.AllocsPerRun(100, func() { index.SearchFqdn(query) }); allocs != 0 {
			t.Errorf("Search(%s) allocates %v times", query, allocs)
		}
	}
	// A caller appending to a shared result must not reach the next list name.
	_ = append(index.SearchFqdn(domain), "overwritten")
	if got := index.SearchDomain("x.com"); !slices.Equal(got, []string{"b"}) {
		t.Fatalf("shared result was overwritten: %v", got)
	}
}
