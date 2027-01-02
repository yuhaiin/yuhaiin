package softether

import (
	"bytes"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/softether/internal/native"
)

func TestUDPV2AuthenticatedFrameAndTamper(t *testing.T) {
	c, s := &native.UDPClientOptions{}, &native.UDPServerOptions{
		Version: 2, Port: 5555, ClientCookie: 789, ServerCookie: 789,
	}
	if _, err := rand.Read(c.KeyV2[:]); err != nil {
		t.Fatal(err)
	}
	s.KeyV2 = c.KeyV2
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	u, err := newUDPAcceleration(socket, net.IPv4(127, 0, 0, 1), c, s)
	if err != nil {
		t.Fatal(err)
	}
	frame := []byte("test Ethernet frame")
	packet, err := u.seal(frame)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := u.open(packet)
	if err != nil || !bytes.Equal(decoded, frame) {
		t.Fatalf("UDP decoded %q error %v", decoded, err)
	}
	packet[len(packet)-1] ^= 0x01
	if _, err := u.open(packet); err == nil {
		t.Fatal("accepted altered authenticated UDP payload")
	}
}

func TestUDPStabilityRestartsAfterAcknowledgementGap(t *testing.T) {
	sock, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	u := &udpAcceleration{sock: sock}
	now := time.Now()
	u.lastSeen.Store(now.Add(-4 * time.Second).UnixNano())
	u.stableSince.Store(now.Add(-20 * time.Second).UnixNano())

	u.observeAcknowledgement(now)
	if got := u.stableSince.Load(); got != now.UnixNano() {
		t.Fatalf("stableSince = %v, want reset to %v", time.Unix(0, got), now)
	}
}
