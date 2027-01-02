package route

import (
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func TestGatewayFallbackReportsFinalRoute(t *testing.T) {
	router := gatewayRoute(t, alwaysRule("gateway", "gateway", contract.Target{Type: "gateway", ID: "g"}), alwaysRule("normal", "direct", contract.Target{}))
	accept := false
	router.SetGatewayHandler(nil, func(*netapi.Context, *netapi.StreamMeta, string) bool { return accept })
	address, _ := netapi.ParseAddress("tcp", "example.com:443")

	ctx := netapi.WithContext(t.Context())
	if router.Intercept(ctx, &netapi.StreamMeta{Address: address}) {
		t.Fatal("declined flow was intercepted")
	}
	if mode := ctx.ConnOptions().RouteMode(); mode != "direct" {
		t.Fatalf("mode = %q, want the final action", mode)
	}
	if history := ctx.MatchHistory(); len(history) != 1 || history[0].RuleID != "normal" {
		t.Fatalf("history mixes evaluations: %+v", history)
	}

	accept = true
	ctx = netapi.WithContext(t.Context())
	if !router.Intercept(ctx, &netapi.StreamMeta{Address: address}) || ctx.ConnOptions().RouteMode() != "gateway" {
		t.Fatalf("accepted flow reports %q", ctx.ConnOptions().RouteMode())
	}
	// A request the gateway sends reports its own route, not the inbound's.
	child := netapi.ForkContext(ctx)
	if _, _, err := router.ResolveTCP(WithoutGateway(child), address, contract.Target{Type: "inherit_route"}); err != nil {
		t.Fatal(err)
	}
	if child.ConnOptions().RouteMode() != "direct" || ctx.ConnOptions().RouteMode() != "gateway" || ctx.MatchHistory()[0].RuleID != "gateway" {
		t.Fatalf("child=%q parent=%q", child.ConnOptions().RouteMode(), ctx.ConnOptions().RouteMode())
	}
}

type fixedLocalConn struct {
	net.Conn
	local   net.Addr
	onClose func()
}

func (c *fixedLocalConn) LocalAddr() net.Addr { return c.local }
func (c *fixedLocalConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	return nil
}

// otherIPAddress is an address that is not the concrete netapi.IPAddr.
type otherIPAddress struct{ netapi.IPAddr }

func TestLoopbackKeepsEntryOfReusedPort(t *testing.T) {
	addr, err := netapi.ParseAddress("tcp", "127.0.0.1:40000")
	if err != nil {
		t.Fatal(err)
	}
	local := &otherIPAddress{addr.(netapi.IPAddr)}
	detector := NewLoopback()
	meta := &netapi.StreamMeta{Source: local}

	var second net.Conn
	first := detector.NewConn(&fixedLocalConn{local: local, onClose: func() {
		// The kernel may hand the port out again right after close.
		if second == nil {
			second = detector.NewConn(&fixedLocalConn{local: local})
		}
	}})
	if !detector.CheckConnLoopback(meta) {
		t.Fatal("active connection not detected")
	}
	for range 2 {
		_ = first.Close()
		if !detector.CheckConnLoopback(meta) {
			t.Fatal("closing the old connection removed the new one")
		}
	}
	_ = second.Close()
	if detector.CheckConnLoopback(meta) {
		t.Fatal("closed connection still registered")
	}
}

func TestDestinationMatchesEitherAddress(t *testing.T) {
	literal, _ := netapi.ParseAddress("tcp", "10.1.2.3:443")
	name, _ := netapi.ParseAddress("tcp", "app.example:443")
	cidr := newDestinationMatcher(contract.DestinationExpr{CIDRs: []string{"10.0.0.0/8"}})
	domain := newDestinationMatcher(contract.DestinationExpr{Domains: []string{"app.example"}})
	for _, pair := range [][2]netapi.Address{{literal, name}, {name, literal}} {
		ctx := netapi.NewPolicyContext()
		ctx.Original = pair[0]
		if !cidr.Match(ctx, pair[1]) || !domain.Match(ctx, pair[1]) {
			t.Fatalf("original=%v resolved=%v not matched", pair[0], pair[1])
		}
	}
}

func TestLocalCacheRulesLongLineAndClose(t *testing.T) {
	lists := &Lists{downloader: NewDownloader(t.TempDir(), nil)}
	var urls []string
	for _, content := range []string{
		"first.example\n# " + strings.Repeat("x", 100<<10) + "\nafter.example\n",
		"second.example\n",
	} {
		file, err := os.CreateTemp(t.TempDir(), "list")
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.WriteString(content)
		if err := errors.Join(err, file.Close()); err != nil {
			t.Fatal(err)
		}
		urls = append(urls, "file://"+file.Name())
	}
	got := slices.Collect(lists.getLocalCacheTrimRuleIter(urls))
	if want := []string{"first.example", "after.example", "second.example"}; !slices.Equal(got, want) {
		t.Fatalf("rules = %v, want %v", got, want)
	}
	for range lists.getLocalCacheTrimRuleIter(urls) {
		break
	}
}
