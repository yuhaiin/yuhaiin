package resolver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

func TestCacheTTL(t *testing.T) {
	a := func(ttl uint32) dns.RR {
		return &dns.A{Hdr: dns.Header{Name: "a.example.", Class: dns.ClassINET, TTL: ttl}, Addr: netip.MustParseAddr("192.0.2.1")}
	}
	soa := func(ttl, minimum uint32) []dns.RR {
		return []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.", Class: dns.ClassINET, TTL: ttl}, SOA: rdata.SOA{Minttl: minimum}}}
	}
	for name, tt := range map[string]struct {
		msg  *dns.Msg
		want uint32
	}{
		"servfail":           {&dns.Msg{Rcode: dns.RcodeServerFailure}, 0},
		"refused":            {&dns.Msg{Rcode: dns.RcodeRefused}, 0},
		"formerr":            {&dns.Msg{Rcode: dns.RcodeFormatError}, 0},
		"notimp":             {&dns.Msg{Rcode: dns.RcodeNotImplemented}, 0},
		"minimum answer":     {&dns.Msg{Answer: []dns.RR{a(600), a(30), a(60)}}, 30},
		"long answer":        {&dns.Msg{Answer: []dns.RR{a(86400)}}, 86400},
		"nodata without soa": {&dns.Msg{}, 300},
		"nodata soa minimum": {&dns.Msg{Ns: soa(900, 20)}, 20},
		"nodata soa ttl":     {&dns.Msg{Ns: soa(10, 900)}, 10},
		"nxdomain capped":    {&dns.Msg{Rcode: dns.RcodeNameError, Ns: soa(86400, 86400)}, 300},
		"nxdomain via cname": {&dns.Msg{Rcode: dns.RcodeNameError, Answer: []dns.RR{a(600)}, Ns: soa(60, 60)}, 60},
	} {
		t.Run(name, func(t *testing.T) {
			if got := cacheTTL(tt.msg); got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestServerFailureIsNotCached(t *testing.T) {
	attempts := 0
	c := NewClient(Config{Name: "servfail"}, TransportFunc(func(_ context.Context, req *Request) (*dns.Msg, error) {
		attempts++
		return &dns.Msg{ID: req.ID, Response: true, Rcode: dns.RcodeServerFailure}, nil
	}))
	defer c.Close()
	for range 2 {
		msg, err := c.Raw(t.Context(), netapi.DNSQuestion{Name: "a.example.", Qtype: dns.TypeA})
		if err != nil || msg.Rcode != dns.RcodeServerFailure {
			t.Fatal(msg, err)
		}
	}
	if attempts != 2 {
		t.Fatalf("upstream attempts = %d, want 2", attempts)
	}
}

func TestReadDohBodyWithoutContentLength(t *testing.T) {
	for _, tt := range []struct {
		size int
		ok   bool
	}{{0, false}, {1, true}, {5000, true}, {pool.MaxSegmentSize, true}, {pool.MaxSegmentSize + 1, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.(http.Flusher).Flush() // forces a chunked response
			_, _ = w.Write(make([]byte, tt.size))
		}))
		resp, err := srv.Client().Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ContentLength != -1 {
			t.Fatalf("content length = %d, want unknown", resp.ContentLength)
		}
		data, err := readDohBody(resp)
		_ = resp.Body.Close()
		srv.Close()
		if (err == nil) != tt.ok || tt.ok && len(data) != dns.MsgPrefixSize+tt.size {
			t.Fatalf("size %d: got %d bytes, err %v", tt.size, len(data), err)
		}
	}
}

func TestDoHCloseReleasesIdleConnections(t *testing.T) {
	tr, err := NewDoH(Config{Host: "https://dns.example/dns-query"})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	tr.(*dohTransport).close = func() { closed = true }
	if err := tr.Close(); err != nil || !closed {
		t.Fatalf("closed=%v err=%v", closed, err)
	}
}
