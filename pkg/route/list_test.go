package route

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type listSettingsStub struct {
	value RouteListSettings
}

func (s *listSettingsStub) ListSettings(context.Context) (RouteListSettings, error) {
	return s.value, nil
}

func (s *listSettingsStub) SaveListSettings(_ context.Context, value RouteListSettings) error {
	s.value = value
	return nil
}

// blockingRouteListBook pauses an index rebuild while it reads a list.
type blockingRouteListBook struct {
	staticRouteListBook
	reading, release chan struct{}
}

func (b blockingRouteListBook) GetRouteList(ctx context.Context, name string) (contractroute.RouteListDetail, error) {
	close(b.reading)
	<-b.release
	return b.staticRouteListBook.GetRouteList(ctx, name)
}

func newDiskHostTrie(t testing.TB, rules map[string][]string) *hostMatcher {
	t.Helper()
	host := newHostTrie(t.TempDir(), true)
	t.Cleanup(func() {
		if err := host.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, list := range slices.Sorted(maps.Keys(rules)) {
		if err := host.Add(slices.Values(rules[list]), list); err != nil {
			t.Fatal(err)
		}
	}
	if err := host.Optimize(); err != nil {
		t.Fatal(err)
	}
	return host
}

func TestHostIndexUpdateKeepsPreviousTrieReadableUntilSwap(t *testing.T) {
	oldDataDir := configuration.DataDir.Load()
	dataDir := t.TempDir()
	configuration.DataDir.Store(dataDir)
	t.Cleanup(func() { configuration.DataDir.Store(oldDataDir) })

	book := blockingRouteListBook{
		staticRouteListBook: staticRouteListBook{detail: contractroute.RouteListDetail{
			Name: "list", Type: "host",
			Source: contractroute.ListSource{Type: "local", Local: &contractroute.LocalSource{Lists: []string{"new.example.com"}}},
		}},
		reading: make(chan struct{}),
		release: make(chan struct{}),
	}
	old := newDiskHostTrie(t, map[string][]string{"list": {"old.example.com"}})
	oldDir := old.dir
	lists := &Lists{lists: book, hostTrie: old}
	lists.hostTrieDisk.Store(true)
	t.Cleanup(func() {
		if err := lists.Close(); err != nil {
			t.Error(err)
		}
	})
	search := func(host string) []string {
		return lists.SearchHost(t.Context(), netapi.DomainAddr{HostnameX: host})
	}

	updated := make(chan struct{})
	go func() {
		lists.refreshHostTrie()
		close(updated)
	}()
	<-book.reading
	during := search("old.example.com")
	close(book.release)
	<-updated
	if !slices.Equal(during, []string{"list"}) {
		t.Fatalf("old index during rebuild = %v, want old list", during)
	}
	if got := search("old.example.com"); len(got) != 0 {
		t.Fatalf("old index after swap = %v, want no matches", got)
	}
	if got := search("new.example.com"); !slices.Equal(got, []string{"list"}) {
		t.Fatalf("new index after swap = %v, want new list", got)
	}
	if _, err := os.Stat(oldDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("replaced index was not removed: %v", err)
	}
}

func TestSearchHostOnDiskDoesNotAllocate(t *testing.T) {
	lists := &Lists{hostTrie: newDiskHostTrie(t, map[string][]string{"list": {"*.example.com", "10.0.0.0/8"}})}
	for _, addr := range []netapi.Address{
		netapi.DomainAddr{HostnameX: "www.example.com"},
		netapi.ParseNetipAddr("tcp", netip.MustParseAddr("10.0.0.1"), 443),
	} {
		if got := lists.SearchHost(t.Context(), addr); !slices.Equal(got, []string{"list"}) {
			t.Fatalf("SearchHost(%s) = %v", addr, got)
		}
		ctx := t.Context()
		if allocs := testing.AllocsPerRun(100, func() { lists.SearchHost(ctx, addr) }); allocs != 0 {
			t.Errorf("SearchHost(%s) allocates %v times", addr, allocs)
		}
	}
}

func TestDiskHostTrieRejectsRulesAfterBuild(t *testing.T) {
	host := newDiskHostTrie(t, nil)
	if err := host.Add(slices.Values([]string{"example.com"}), "late"); err == nil {
		t.Fatal("rule was added to a finished index")
	}
}

func TestRefreshGeoIPSkipsEmptyURL(t *testing.T) {
	lists := &Lists{downloader: NewDownloader(t.TempDir(), nil)}
	if err := lists.refreshGeoip(t.Context(), "", true); err != "" {
		t.Fatalf("refreshGeoip(empty) = %q", err)
	}
}
