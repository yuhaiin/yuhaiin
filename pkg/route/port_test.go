package route

import (
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

func TestPortRanges(t *testing.T) {
	for _, test := range []struct {
		ports   string
		in, out []uint16
	}{
		{"", nil, []uint16{0, 1, 65535}},
		{"443", []uint16{443}, []uint16{0, 442, 444}},
		{"1-65535", []uint16{1, 443, 65535}, []uint16{0}},
		{" 80 - 90 , 443", []uint16{80, 85, 90, 443}, []uint16{79, 91, 442}},
		// Unsorted, overlapping and nested ranges.
		{"100-200,10-20,150-300,120-130,20,65535", []uint16{10, 20, 100, 135, 200, 300, 65535}, []uint16{9, 21, 99, 301, 65534}},
		{"0,5-1,x,70000,1-70000,-5,7", []uint16{7}, []uint16{0, 1, 5, 6, 8}},
	} {
		p := NewPort(test.ports)
		for want, ports := range map[bool][]uint16{true: test.in, false: test.out} {
			for _, port := range ports {
				addr, err := netapi.ParseAddressPort("tcp", "192.0.2.1", port)
				if err != nil {
					t.Fatal(err)
				}
				if got := p.Match(netapi.WithContext(t.Context()), addr); got != want {
					t.Errorf("%q matches %d: %v, want %v", test.ports, port, got, want)
				}
			}
		}
	}
}
