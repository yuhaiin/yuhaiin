package hysteria2

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	node "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type happyEyeballsTestConn struct {
	closed atomic.Bool
}

func (c *happyEyeballsTestConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestRaceUDPAddressesClosesLateWinner(t *testing.T) {
	slow := &happyEyeballsTestConn{}
	fast := &happyEyeballsTestConn{}
	lateClosed := make(chan struct{})
	targets := []*net.UDPAddr{
		{IP: net.IPv4(127, 0, 0, 1), Port: 1},
		{IP: net.IPv4(127, 0, 0, 1), Port: 2},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, remote, err := raceUDPAddresses(ctx, targets, func(ctx context.Context, remote *net.UDPAddr) (*happyEyeballsTestConn, error) {
		if remote.Port == 2 {
			return fast, nil
		}
		<-ctx.Done()
		defer close(lateClosed)
		return slow, nil // An in-flight dial can finish after cancellation.
	})
	if err != nil {
		t.Fatal(err)
	}
	if conn != fast || remote.Port != 2 {
		t.Fatalf("wrong winner: %v, %v", conn, remote)
	}
	select {
	case <-lateClosed:
	case <-time.After(time.Second):
		t.Fatal("losing dial was not canceled")
	}
	// lateClosed fires when the dial returns; the racer closes the late
	// connection afterwards, so wait for that close rather than racing it.
	deadline := time.Now().Add(time.Second)
	for !slow.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !slow.closed.Load() {
		t.Fatal("late successful connection leaked")
	}
	if fast.closed.Load() {
		t.Fatal("winning connection was closed")
	}
	_ = conn.Close()
}

func TestRaceUDPAddressesAllFail(t *testing.T) {
	targets := []*net.UDPAddr{
		{IP: net.IPv4(127, 0, 0, 1), Port: 1},
		{IP: net.IPv4(127, 0, 0, 1), Port: 2},
	}
	_, _, err := raceUDPAddresses(t.Context(), targets, func(context.Context, *net.UDPAddr) (*happyEyeballsTestConn, error) {
		return nil, errors.New("unreachable")
	})
	if err == nil || strings.Count(err.Error(), "unreachable") != 2 {
		t.Fatalf("lost individual dial errors: %v", err)
	}
}

func TestHysteria2HappyEyeballsChoosesReachableRelay(t *testing.T) {
	backend, ca, _, handler := newTestServer(t, "")
	relay := newAddressTestRelay(t, "127.0.0.2:0", backend)
	blackhole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	tracker := &addressTestDialer{}
	config := node.Hysteria2{
		Host:          blackhole.LocalAddr().String(),
		HopAddresses:  []string{relay.front.LocalAddr().String()},
		HappyEyeballs: true,
		Auth:          "secret",
		TLS:           node.TLS{CACert: [][]byte{ca}, ServerNames: []string{"test.example"}},
	}
	proxy, err := NewClient(config, tracker)
	if err != nil {
		t.Fatal(err)
	}
	client := proxy.(*Client)
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	target, _ := netapi.ParseAddress("tcp", "example.com:443")
	stream, err := client.Conn(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	select {
	case <-handler.streams:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if client.preferred == nil || client.preferred.String() != relay.front.LocalAddr().String() {
		t.Fatalf("selected %v, want %v", client.preferred, relay.front.LocalAddr())
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for tracker.closed.Load() != tracker.opened.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tracker.opened.Load() < 2 || tracker.opened.Load() != tracker.closed.Load() {
		t.Fatalf("socket leak: opened=%d closed=%d", tracker.opened.Load(), tracker.closed.Load())
	}
}

func TestHysteria2HappyEyeballsDefaultDualStack(t *testing.T) {
	backend, ca, _, _ := newTestServer(t, "")
	relay := newAddressTestRelay(t, "127.0.0.2:0", backend)
	_, port, err := net.SplitHostPort(relay.front.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	var dnsCalls atomic.Int32
	resolverCtx := netapi.WithContext(t.Context())
	resolverCtx.ConnOptions().Resolver().SetResolver(&addressHopTestResolver{
		lookup: func(context.Context, string) (*netapi.IPs, error) {
			dnsCalls.Add(1)
			return &netapi.IPs{
				A:    []net.IP{net.ParseIP("127.0.0.2")},
				AAAA: []net.IP{net.ParseIP("::1")},
			}, nil
		},
	})
	proxy, err := NewClient(node.Hysteria2{
		Host: net.JoinHostPort("dual.example", port),
		Auth: "secret",
		TLS:  node.TLS{CACert: [][]byte{ca}, ServerNames: []string{"test.example"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(resolverCtx, 7*time.Second)
	defer cancel()
	target, _ := netapi.ParseAddress("tcp", "example.com:443")
	stream, err := proxy.Conn(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	client := proxy.(*Client)
	if client.preferred == nil || client.preferred.IP.To4() == nil {
		t.Fatalf("did not fall back to IPv4: %v", client.preferred)
	}
	if dnsCalls.Load() != 2 {
		t.Fatalf("DNS lookups = %d, want two family queries", dnsCalls.Load())
	}
}

func TestHappyEyeballsv2PrefersIPv6AfterQuickAAAA(t *testing.T) {
	batches := make(chan happyEyeballsBatch, 2)
	go func() {
		batches <- happyEyeballsBatch{addrs: []*net.UDPAddr{{IP: net.IPv4(127, 0, 0, 1), Port: 443}}}
		time.Sleep(10 * time.Millisecond)
		batches <- happyEyeballsBatch{addrs: []*net.UDPAddr{{IP: net.ParseIP("::1"), Port: 443}}}
		close(batches)
	}()
	conn, addr, err := raceHappyEyeballsv2(t.Context(), batches, nil, false, func(context.Context, *net.UDPAddr) (*happyEyeballsTestConn, error) {
		return &happyEyeballsTestConn{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if addr.IP.To4() != nil {
		t.Fatalf("IPv4 won before 50ms resolution delay: %s", addr)
	}
}

type slowAAAAResolver struct {
	netapi.Resolver
	started chan struct{}
}

func (r *slowAAAAResolver) LookupIP(ctx context.Context, _ string, opts ...func(*netapi.LookupIPOption)) (*netapi.IPs, error) {
	var option netapi.LookupIPOption
	for _, opt := range opts {
		opt(&option)
	}
	if option.Mode == netapi.ResolverModePreferIPv6 {
		close(r.started)
		<-ctx.Done() // AAAA can hang; IPv4 must not wait for it.
		return nil, ctx.Err()
	}
	return &netapi.IPs{A: []net.IP{net.ParseIP("127.0.0.2")}}, nil
}

func TestHysteria2HappyEyeballsv2DoesNotWaitForAAAA(t *testing.T) {
	backend, ca, _, _ := newTestServer(t, "")
	relay := newAddressTestRelay(t, "127.0.0.2:0", backend)
	_, port, err := net.SplitHostPort(relay.front.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	resolver := &slowAAAAResolver{started: make(chan struct{})}
	setupCtx := netapi.WithContext(t.Context())
	setupCtx.ConnOptions().Resolver().SetResolver(resolver)
	proxy, err := NewClient(node.Hysteria2{
		Host: net.JoinHostPort("dual.example", port),
		Auth: "secret",
		TLS:  node.TLS{CACert: [][]byte{ca}, ServerNames: []string{"test.example"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(setupCtx, 5*time.Second)
	defer cancel()
	target, _ := netapi.ParseAddress("tcp", "example.com:443")
	stream, err := proxy.Conn(ctx, target)
	if err != nil {
		t.Fatalf("IPv4 was blocked by AAAA query: %v", err)
	}
	defer stream.Close()
	select {
	case <-resolver.started:
	default:
		t.Fatal("AAAA query was not started concurrently")
	}
}

func TestHappyEyeballsv2DeduplicatesIPv4Forms(t *testing.T) {
	var dials atomic.Int32
	batches := make(chan happyEyeballsBatch, 1)
	batches <- happyEyeballsBatch{addrs: []*net.UDPAddr{
		{IP: net.IPv4(192, 0, 2, 1), Port: 443},          // 16-byte form
		{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 443},    // 4-byte form
		{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 443}, // mapped form
	}}
	close(batches)
	_, _, err := raceHappyEyeballsv2(t.Context(), batches, nil, true, func(context.Context, *net.UDPAddr) (*happyEyeballsTestConn, error) {
		dials.Add(1)
		return nil, errors.New("unreachable")
	})
	if err == nil {
		t.Fatal("expected failure")
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1 for one endpoint", dials.Load())
	}
}

func TestHappyEyeballsv2PreferredEndpointFirst(t *testing.T) {
	// The previously successful IPv4 endpoint must be tried first even though
	// IPv6 is the preferred family and it is listed after other candidates.
	preferred := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9).To4(), Port: 443}
	batches := make(chan happyEyeballsBatch, 2)
	batches <- happyEyeballsBatch{addrs: []*net.UDPAddr{
		{IP: net.ParseIP("2001:db8::1"), Port: 443},
		{IP: net.IPv4(192, 0, 2, 1), Port: 443},
		{IP: net.IPv4(192, 0, 2, 9), Port: 443},
	}}
	close(batches)
	var first atomic.Pointer[net.UDPAddr]
	start := time.Now()
	conn, addr, err := raceHappyEyeballsv2(t.Context(), batches, preferred, false, func(_ context.Context, remote *net.UDPAddr) (*happyEyeballsTestConn, error) {
		first.CompareAndSwap(nil, remote)
		return &happyEyeballsTestConn{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := first.Load(); happyEyeballsKey(got) != happyEyeballsKey(preferred) || happyEyeballsKey(addr) != happyEyeballsKey(preferred) {
		t.Fatalf("first attempt %v, winner %v, want %v", got, addr, preferred)
	}
	if elapsed := time.Since(start); elapsed >= happyEyeballsDelay {
		t.Fatalf("preferred endpoint was delayed by %v", elapsed)
	}
}

func collectHappyEyeballsAnswers(t *testing.T, ctx context.Context, config node.Hysteria2, preferred *net.UDPAddr) []*net.UDPAddr {
	t.Helper()
	batches, err := happyEyeballsAnswers(ctx, config, preferred)
	if err != nil {
		t.Fatal(err)
	}
	var got []*net.UDPAddr
	for batch := range batches {
		got = append(got, batch.addrs...)
	}
	return got
}

func TestHappyEyeballsAnswersSamplesBesidesPreferredPort(t *testing.T) {
	preferred := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1500}
	sampled := make(map[int]struct{})
	for range 50 {
		got := collectHappyEyeballsAnswers(t, t.Context(), node.Hysteria2{Host: "127.0.0.1:1000-2000"}, preferred)
		if len(got) != 2 || got[0].Port != 1500 {
			t.Fatalf("got %v, want port 1500 and one alternative", got)
		}
		if port := got[1].Port; port == 1500 || port < 1000 || port > 2000 {
			t.Fatalf("alternative port %d", port)
		}
		sampled[got[1].Port] = struct{}{}
	}
	if len(sampled) < 2 {
		t.Fatal("alternative port never rotated")
	}
	// A preferred port outside the configured range is ignored.
	got := collectHappyEyeballsAnswers(t, t.Context(), node.Hysteria2{Host: "127.0.0.1:3000-3001"}, preferred)
	if len(got) != 1 || (got[0].Port != 3000 && got[0].Port != 3001) {
		t.Fatalf("got %v, want one port in 3000-3001", got)
	}
	// A single port has no alternative.
	got = collectHappyEyeballsAnswers(t, t.Context(), node.Hysteria2{Host: "127.0.0.1:1500"}, preferred)
	if len(got) != 1 || got[0].Port != 1500 {
		t.Fatalf("got %v, want only port 1500", got)
	}
}

func TestHappyEyeballsAnswersDeduplicatesEntries(t *testing.T) {
	ctx := netapi.WithContext(t.Context())
	ctx.ConnOptions().Resolver().SetResolver(&addressHopTestResolver{lookup: func(context.Context, string) (*netapi.IPs, error) {
		return &netapi.IPs{A: []net.IP{net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)}}, nil
	}})
	// Only the preferred IP gets the extra candidate, and a repeated entry
	// contributes nothing, whether it is a hostname or a literal.
	got := collectHappyEyeballsAnswers(t, ctx, node.Hysteria2{
		Host:         "relay.example:1000-2000",
		HopAddresses: []string{"RELAY.example.:1000-2000", "192.0.2.3:443", "192.0.2.3:443"},
	}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 1500})
	count := make(map[string]int)
	for _, addr := range got {
		count[addr.IP.String()]++
	}
	if len(got) != 4 || count["192.0.2.1"] != 1 || count["192.0.2.2"] != 2 || count["192.0.2.3"] != 1 {
		t.Fatalf("candidates = %v", got)
	}
}

func TestHappyEyeballsv2WaitsBrieflyForPreferredEndpoint(t *testing.T) {
	ipv6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}
	preferred := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 443}
	for _, tc := range []struct {
		name    string
		arrives bool
		want    *net.UDPAddr
	}{
		{name: "answer close behind", arrives: true, want: preferred},
		{name: "answer missing", want: ipv6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				batches := make(chan happyEyeballsBatch, 2) // never closed: a lookup is still pending
				batches <- happyEyeballsBatch{addrs: []*net.UDPAddr{ipv6}}
				if tc.arrives {
					time.AfterFunc(10*time.Millisecond, func() {
						batches <- happyEyeballsBatch{addrs: []*net.UDPAddr{preferred}}
					})
				}
				start := time.Now()
				_, addr, err := raceHappyEyeballsv2(t.Context(), batches, preferred, false, func(context.Context, *net.UDPAddr) (*happyEyeballsTestConn, error) {
					return &happyEyeballsTestConn{}, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if addr != tc.want {
					t.Fatalf("first attempt = %v, want %v", addr, tc.want)
				}
				if elapsed := time.Since(start); elapsed > happyEyeballsResolutionDelay {
					t.Fatalf("first attempt delayed by %v", elapsed)
				}
			})
		})
	}
}

func TestHappyEyeballsv2ReportsRelevantDNSErrors(t *testing.T) {
	notFound := func(host string) happyEyeballsBatch {
		return happyEyeballsBatch{host: host, err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
	}
	batches := make(chan happyEyeballsBatch, 5)
	batches <- notFound("v4only.example")
	batches <- happyEyeballsBatch{host: "v4only.example", addrs: []*net.UDPAddr{{IP: net.IPv4(192, 0, 2, 1), Port: 443}}}
	batches <- notFound("typo.example")
	batches <- happyEyeballsBatch{host: "slow.example", err: &net.DNSError{Err: "lookup timed out", Name: "slow.example", IsTimeout: true}}
	batches <- happyEyeballsBatch{host: "slow.example", addrs: []*net.UDPAddr{{IP: net.IPv4(192, 0, 2, 2), Port: 443}}}
	close(batches)
	_, _, err := raceHappyEyeballsv2(t.Context(), batches, nil, true, func(context.Context, *net.UDPAddr) (*happyEyeballsTestConn, error) {
		return nil, errors.New("unreachable")
	})
	if err == nil {
		t.Fatal("expected failure")
	}
	message := err.Error()
	if strings.Count(message, "unreachable") != 2 || !strings.Contains(message, "typo.example") || !strings.Contains(message, "lookup timed out") {
		t.Fatalf("lost a relevant error: %v", err)
	}
	if strings.Contains(message, "v4only.example") {
		t.Fatalf("reported the missing address family of a resolved host: %v", err)
	}
}

func TestHappyEyeballsAcceptsScopedIPv6(t *testing.T) {
	config := node.Hysteria2{Host: "[fe80::1%eth0]:443", HopAddresses: []string{"[fe80::1%eth1]:443"}, Auth: "secret"}
	if _, err := NewClient(config, nil); err == nil {
		t.Fatal("periodic address hopping accepted a scoped IPv6 address")
	}
	config.HappyEyeballs = true
	client, err := NewClient(config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	got := collectHappyEyeballsAnswers(t, t.Context(), config, nil)
	if len(got) != 2 || got[0].Zone != "eth0" || got[1].Zone != "eth1" {
		t.Fatalf("candidates = %v, want both zones", got)
	}
}

func TestPortRangesRandomAndContains(t *testing.T) {
	ranges, err := parseHopPorts("10-12,20,30-31")
	if err != nil {
		t.Fatal(err)
	}
	want := ranges.Ports()
	for i := range want {
		if got, ok := ranges.random(func(int) int { return i }, 0); !ok || got != want[i] {
			t.Fatalf("random index %d = %d, want %d", i, got, want[i])
		}
	}
	for _, exclude := range want {
		remaining := slices.DeleteFunc(slices.Clone(want), func(p uint16) bool { return p == exclude })
		for i := range remaining {
			got, ok := ranges.random(func(n int) int {
				if n != len(remaining) {
					t.Fatalf("sampled from %d ports, want %d", n, len(remaining))
				}
				return i
			}, exclude)
			if !ok || got != remaining[i] {
				t.Fatalf("random index %d without %d = %d, want %d", i, exclude, got, remaining[i])
			}
		}
	}
	if got, ok := (portRanges{{Start: 65535, End: 65535}}).random(rand.IntN, 65535); ok {
		t.Fatalf("random returned excluded port %d", got)
	}
	for _, p := range want {
		if !ranges.contains(p) {
			t.Fatalf("contains(%d) = false", p)
		}
	}
	for _, p := range []uint16{9, 13, 19, 21, 29, 32} {
		if ranges.contains(p) {
			t.Fatalf("contains(%d) = true", p)
		}
	}
}

type hysteria2TestParent struct {
	netapi.Proxy
	packetConn func(context.Context, netapi.Address) (net.PacketConn, error)
}

func (*hysteria2TestParent) Close() error { return nil }
func (p *hysteria2TestParent) PacketConn(ctx context.Context, addr netapi.Address) (net.PacketConn, error) {
	return p.packetConn(ctx, addr)
}

func TestHysteria2HappyEyeballsKeepsPreferredAfterFailure(t *testing.T) {
	unreachable := errors.New("network is unreachable")
	proxy, err := NewClient(node.Hysteria2{
		Host: "192.0.2.2:443",
		Auth: "secret",
		TLS:  node.TLS{InsecureSkipVerify: true},
	}, &hysteria2TestParent{packetConn: func(context.Context, netapi.Address) (net.PacketConn, error) {
		return nil, unreachable
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	client := proxy.(*Client)
	previous := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	client.preferred = previous
	if _, err := client.getSession(t.Context()); !errors.Is(err, unreachable) {
		t.Fatalf("getSession = %v, want %v", err, unreachable)
	}
	if client.preferred != previous {
		t.Fatalf("preferred endpoint reset to %v after failure", client.preferred)
	}
}

// The caller that happens to start the shared setup may be the first to leave.
func TestHysteria2SessionSetupSurvivesCallerCancellation(t *testing.T) {
	host, ca, _, _ := newTestServer(t, "")
	dialing, release := make(chan struct{}), make(chan struct{})
	var dials atomic.Int32
	proxy, err := NewClient(node.Hysteria2{
		Host: host,
		Auth: "secret",
		TLS:  node.TLS{CACert: [][]byte{ca}, ServerNames: []string{"test.example"}},
	}, &hysteria2TestParent{packetConn: func(ctx context.Context, _ netapi.Address) (net.PacketConn, error) {
		if dials.Add(1) == 1 {
			close(dialing)
		}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	client := proxy.(*Client)

	firstCtx, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	first := make(chan error, 1)
	go func() {
		_, err := client.getSession(firstCtx)
		first <- err
	}()
	<-dialing
	second := make(chan error, 1)
	go func() {
		_, err := client.getSession(t.Context())
		second <- err
	}()
	cancelFirst()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller = %v", err)
	}
	close(release)
	if err := <-second; err != nil {
		t.Fatalf("remaining caller = %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want one shared setup", dials.Load())
	}
}

func TestHysteria2CloseInterruptsSessionSetup(t *testing.T) {
	dialing := make(chan struct{})
	proxy, err := NewClient(node.Hysteria2{Host: "192.0.2.1:443", Auth: "secret"},
		&hysteria2TestParent{packetConn: func(ctx context.Context, _ netapi.Address) (net.PacketConn, error) {
			close(dialing)
			<-ctx.Done()
			return nil, ctx.Err()
		}})
	if err != nil {
		t.Fatal(err)
	}
	client := proxy.(*Client)
	waiting := make(chan error, 1)
	go func() {
		_, err := client.getSession(t.Context())
		waiting <- err
	}()
	<-dialing
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-waiting; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("waiting caller = %v, want %v", err, net.ErrClosed)
	}
	if _, err := client.getSession(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("getSession after Close = %v, want %v", err, net.ErrClosed)
	}
}
