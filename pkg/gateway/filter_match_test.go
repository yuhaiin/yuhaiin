package gateway

import (
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"regexp"
	"runtime"
	"strings"
	"testing"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
)

// referenceExpression is the definition of the filter syntax.
func referenceExpression(f urlFilter) *regexp.Regexp {
	parts := strings.Split(f.pattern, "*")
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	expression := "^" + strings.Join(parts, ".*")
	if f.end {
		expression += "$"
	}
	return regexp.MustCompile(expression)
}

func TestURLFilterMatchesLikeExpression(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	text := func(alphabet string, n int) string {
		b := make([]byte, random.IntN(n))
		for i := range b {
			b[i] = alphabet[random.IntN(len(alphabet))]
		}
		return string(b)
	}
	matched := 0
	for range 20_000 {
		// Few distinct characters make repeated and overlapping parts likely.
		rule := "||example.com/" + text("ab*", 8)
		if random.IntN(2) == 0 {
			rule += "|"
		}
		_, f, err := parseURLFilter(rule)
		if err != nil {
			t.Fatal(rule, err)
		}
		expression := referenceExpression(f)
		for range 5 {
			path := "/" + text("ab", 10)
			want := expression.MatchString(path)
			if got := f.match(path); got != want {
				t.Fatalf("%s on %q = %v, want %v", rule, path, got, want)
			}
			if want {
				matched++
			}
		}
	}
	if matched < 1000 {
		t.Fatalf("only %d paths matched", matched)
	}
}

func TestURLFilterHostRulesAndExceptions(t *testing.T) {
	p, err := CompileFilters([]contract.FilterList{{ID: "l", Enabled: true, Text: strings.Join([]string{
		"||ads.example^", "||site.example/banner", "||whole.example|",
		"@@||good.ads.example/ok*", "||good.ads.example/ok",
	}, "\n")}})
	if err != nil {
		t.Fatal(err)
	}
	for url, want := range map[string]bool{
		"http://ads.example/":                true,
		"http://x.ads.example/any?q=1":       true,
		"http://notads.example/":             false,
		"http://site.example/banner.png?a=b": true,
		"http://site.example/":               false,
		"http://whole.example/":              false, // a path is never empty
		"http://good.ads.example/ok/1":       false,
		"http://good.ads.example/other":      true,
	} {
		if got := p.blocked(httptest.NewRequest("GET", url, nil)); got != want {
			t.Errorf("%s blocked = %v, want %v", url, got, want)
		}
	}
}

func benchmarkFilterList() []contract.FilterList {
	var b strings.Builder
	for i := range 50_000 {
		if i%5 == 0 {
			fmt.Fprintf(&b, "||host%d.example/ads/*/banner%d\n", i%10_000, i)
		} else {
			fmt.Fprintf(&b, "||tracker%d.example^\n", i)
		}
	}
	return []contract.FilterList{{ID: "l", Enabled: true, Text: b.String()}}
}

func BenchmarkCompileFilters50k(b *testing.B) {
	lists := benchmarkFilterList()
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	var p *filterPolicy
	b.ReportAllocs()
	for b.Loop() {
		p, _ = CompileFilters(lists)
	}
	b.ReportMetric(float64(heap()-before)/(1<<20), "heap-MiB")
	runtime.KeepAlive(p)
	runtime.KeepAlive(lists)
}

func BenchmarkFilterBlocked(b *testing.B) {
	p, err := CompileFilters(benchmarkFilterList())
	if err != nil {
		b.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://host5.example/ads/2027/none", nil)
	b.ReportAllocs()
	for b.Loop() {
		p.blocked(r)
	}
}
