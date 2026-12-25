package interfaces

import (
	"net"
	"net/netip"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/utils/assert"
)

func TestGetRouter(t *testing.T) {
	r, err := routes()
	assert.NoError(t, err)

	c := r.ToTrie()

	t.Log(c.Search("10.0.2.1"))
	t.Log(c.Search("244.178.44.111"))
	t.Log(c.Search("127.0.0.1"))
}

func TestRouterTrieKeepsRouteTableSemantics(t *testing.T) {
	route := func(prefix, iface string) rtInfo {
		return rtInfo{Dst: netip.MustParsePrefix(prefix), OutputIface: iface}
	}
	c := router{
		v4: []rtInfo{
			route("0.0.0.0/0", "eth0"),
			route("10.0.0.0/8", "tun0"),
			route("10.0.0.0/8", "eth1"),
			route("10.0.0.0/8", "tun0"),
		},
		v6: []rtInfo{
			route("::ffff:0.0.0.0/96", "lo"),
			route("::/0", "eth0"),
			route("2001:db8::/32", "tun0"),
		},
	}.ToTrie()

	for _, tc := range []struct{ ip, want string }{
		{"192.0.2.1", "eth0"}, // not the IPv4-mapped route
		{"10.1.2.3", "tun0"},  // the last duplicate wins
		{"2001:db8::1", "tun0"},
		{"2001:4860::8888", "eth0"},
	} {
		if got, ok := c.LookupIP(net.ParseIP(tc.ip)); !ok || got != tc.want {
			t.Errorf("route for %s = %q, %v; want %q", tc.ip, got, ok, tc.want)
		}
	}
}
