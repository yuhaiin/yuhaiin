package vless

import (
	"bytes"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/pipe"
)

func TestPacketReadSkipsResponseHeader(t *testing.T) {
	local, remote := pipe.Pipe()
	defer local.Close()
	defer remote.Close()
	go func() {
		// version, addon length, addon, then two packets
		_, _ = remote.Write([]byte{Version, 2, 'x', 'y', 0, 5, 'h', 'e', 'l', 'l', 'o', 0, 2, 'o', 'k'})
	}()
	conn := &Conn{Conn: local, udp: true, dst: netapi.EmptyAddr}

	// The first packet does not fit: the rest must not be read past the buffer.
	buf := make([]byte, 3)
	var got [][]byte
	for range 3 {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, bytes.Clone(buf[:n]))
	}
	if s := bytes.Join(got, []byte("|")); string(s) != "hel|lo|ok" {
		t.Fatalf("packets = %q", s)
	}
}
