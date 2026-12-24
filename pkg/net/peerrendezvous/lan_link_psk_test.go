package peerrendezvous

import (
	"bytes"
	json "encoding/json/v2"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// linkPipe connects two exchanges without a coordinator. drop filters packets.
type linkPipe struct {
	t         *testing.T
	exchanges [2]*LinkExchange
	sockets   [2]*Socket
	drop      func(from Role, packet []byte) bool
	mu        sync.Mutex
	sent      [][]byte
}

type linkPipeConn struct {
	net.PacketConn
	pipe *linkPipe
	role Role
}

func (c linkPipeConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.pipe.mu.Lock()
	c.pipe.sent = append(c.pipe.sent, append([]byte{byte(c.role)}, p...))
	c.pipe.mu.Unlock()
	return len(p), nil
}

var testLinkAddr = net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:9"))

func newLinkPipe(t *testing.T) *linkPipe {
	p := &linkPipe{t: t, drop: func(Role, []byte) bool { return false }}
	for _, role := range []Role{Publisher, Dialer} {
		p.restart(role)
	}
	return p
}

func (p *linkPipe) restart(role Role) {
	p.t.Helper()
	x, err := NewLinkExchange([32]byte{1}, role, [32]byte{byte(role) + 2}, LinkOffer{
		PublisherIP: netip.MustParseAddr("10.0.0.1"), ClientIP: netip.MustParseAddr("10.0.0.2"), Routes: []string{"192.168.1.0/24"},
	})
	if err != nil {
		p.t.Fatal(err)
	}
	p.exchanges[role] = x
	p.sockets[role] = &Socket{PacketConn: linkPipeConn{pipe: p, role: role}}
	p.sockets[role].peer.Store(testLinkAddr)
}

// legacyPublisher makes the publisher behave like one without preshared keys.
func (p *linkPipe) legacyPublisher() {
	x := p.exchanges[Publisher]
	var offer map[string]any
	if err := json.Unmarshal(x.offer, &offer); err != nil {
		p.t.Fatal(err)
	}
	if _, ok := offer["pskVersion"]; !ok {
		p.t.Fatal("publisher does not advertise preshared keys")
	}
	delete(offer, "pskVersion")
	x.offer, _ = json.Marshal(offer)
	p.dropPSK(Dialer)
}

// dropPSK hides every preshared key message from one side.
func (p *linkPipe) dropPSK(from Role) {
	p.drop = func(role Role, packet []byte) bool {
		return role == from && bytes.HasPrefix(packet, []byte(linkPSKMagic))
	}
}

// tick runs one dialer request and delivers packets until both sides are idle.
func (p *linkPipe) tick() {
	p.exchanges[Dialer].request(p.sockets[Dialer])
	p.deliver()
}

func (p *linkPipe) deliver() {
	for {
		p.mu.Lock()
		sent := p.sent
		p.sent = nil
		p.mu.Unlock()
		if len(sent) == 0 {
			return
		}
		for _, packet := range sent {
			from := Role(packet[0])
			if !p.drop(from, packet[1:]) {
				p.exchanges[1-from].receive(p.sockets[1-from], packet[1:], testLinkAddr)
			}
		}
	}
}

func (p *linkPipe) result(role Role) (LinkOffer, bool) {
	select {
	case offer := <-p.exchanges[role].Results():
		return offer, true
	default:
		return LinkOffer{}, false
	}
}

// negotiate runs a tick with a publisher whose tunnel installs keys, and
// returns the key each side ends up with.
func (p *linkPipe) negotiate() (publisher, dialer [32]byte) {
	p.t.Helper()
	p.tick()
	offer, ok := p.result(Publisher)
	if !ok {
		p.t.Fatal("publisher got no request")
	}
	p.exchanges[Publisher].PreSharedKeyInstalled(offer.PreSharedKey)
	p.deliver()
	result, ok := p.result(Dialer)
	if !ok {
		p.t.Fatal("dialer got no offer")
	}
	return offer.PreSharedKey, result.PreSharedKey
}

func TestLinkPreSharedKey(t *testing.T) {
	p := newLinkPipe(t)
	p.tick()
	offer, ok := p.result(Publisher)
	if !ok || offer.PreSharedKey == [32]byte{} || offer.PublicKey != p.exchanges[Dialer].localKey {
		t.Fatalf("publisher result = %+v, %v", offer, ok)
	}
	if _, ok := p.result(Dialer); ok {
		t.Fatal("dialer started before the publisher installed the key")
	}
	p.exchanges[Publisher].PreSharedKeyInstalled(offer.PreSharedKey)
	p.deliver()
	result, ok := p.result(Dialer)
	if !ok || result.PreSharedKey != offer.PreSharedKey {
		t.Fatalf("dialer result = %+v, %v", result, ok)
	}

	// The key stays while both sides run.
	for range 3 {
		p.tick()
		if result, ok := p.result(Dialer); !ok || result.PreSharedKey != offer.PreSharedKey {
			t.Fatalf("key changed in steady state: %v", ok)
		}
		if _, ok := p.result(Publisher); ok {
			t.Fatal("publisher changed the key in steady state")
		}
	}
	if data, _ := json.Marshal(offer); bytes.Contains(bytes.ToLower(data), []byte("presharedkey")) {
		t.Fatal("offer serializes the preshared key")
	}
}

func TestLinkPreSharedKeyLegacyPeers(t *testing.T) {
	t.Run("publisher", func(t *testing.T) {
		p := newLinkPipe(t)
		p.legacyPublisher()
		if publisher, dialer := p.negotiate(); publisher != dialer || dialer != [32]byte{} {
			t.Fatal("negotiated a key with a legacy publisher")
		}
	})
	t.Run("dialer", func(t *testing.T) {
		p := newLinkPipe(t)
		p.dropPSK(Dialer) // a legacy dialer sends only offer requests
		p.tick()
		if offer, ok := p.result(Publisher); !ok || offer.PreSharedKey != [32]byte{} {
			t.Fatalf("publisher result = %+v, %v", offer, ok)
		}
	})
}

func TestLinkPreSharedKeyRestarts(t *testing.T) {
	for _, role := range []Role{Publisher, Dialer} {
		p := newLinkPipe(t)
		first, _ := p.negotiate()
		p.restart(role)
		// The first tick can be spent on finding out about the restart.
		for range 3 {
			p.tick()
			if offer, ok := p.result(Publisher); ok {
				p.exchanges[Publisher].PreSharedKeyInstalled(offer.PreSharedKey)
				p.deliver()
			}
		}
		result, ok := p.result(Dialer)
		if !ok || result.PreSharedKey == [32]byte{} || result.PreSharedKey == first || result.PreSharedKey != p.exchanges[Publisher].psk.key {
			t.Errorf("role %d restart: no new shared key (%v)", role, ok)
		}
	}
}

func TestLinkPreSharedKeyDowngrade(t *testing.T) {
	p := newLinkPipe(t)
	p.negotiate()
	p.restart(Publisher)
	p.legacyPublisher()
	p.tick()
	if result, ok := p.result(Dialer); !ok || result.PreSharedKey != [32]byte{} {
		t.Fatal("dialer kept the key of a downgraded publisher")
	}

	p = newLinkPipe(t)
	p.negotiate()
	p.dropPSK(Dialer)
	p.tick()
	if _, ok := p.result(Publisher); ok {
		t.Fatal("publisher dropped the key too early")
	}
	p.exchanges[Publisher].psk.lastSeen = time.Now().Add(-linkPSKTimeout)
	p.tick()
	if offer, ok := p.result(Publisher); !ok || offer.PreSharedKey != [32]byte{} {
		t.Fatal("publisher kept the key of a downgraded dialer")
	}

	// A dialer that was only unreachable gets a new key.
	p.drop = func(Role, []byte) bool { return false }
	p.tick()
	p.tick()
	if offer, ok := p.result(Publisher); !ok || offer.PreSharedKey == [32]byte{} {
		t.Fatal("dialer did not recover the key")
	}
}

func TestLinkPreSharedKeyLossAndReplay(t *testing.T) {
	p := newLinkPipe(t)
	var request []byte
	p.drop = func(from Role, packet []byte) bool {
		if from == Dialer && bytes.HasPrefix(packet, []byte(linkPSKMagic)) {
			request = bytes.Clone(packet)
		}
		return from == Publisher && bytes.HasPrefix(packet, []byte(linkPSKMagic))
	}
	p.tick()
	offer, _ := p.result(Publisher)
	p.exchanges[Publisher].PreSharedKeyInstalled(offer.PreSharedKey)
	p.deliver()
	if _, ok := p.result(Dialer); ok {
		t.Fatal("dialer used the offer without the key")
	}
	p.drop = func(Role, []byte) bool { return false }
	p.tick()
	if result, ok := p.result(Dialer); !ok || result.PreSharedKey != offer.PreSharedKey {
		t.Fatal("a repeated request did not return the same key")
	}
	if _, ok := p.result(Publisher); ok {
		t.Fatal("a repeated request changed the key")
	}

	// A new dialer session replaces the key; the old request must not.
	p.restart(Dialer)
	current, _ := p.negotiate()
	if current == offer.PreSharedKey {
		t.Fatal("new session reused the key")
	}
	p.exchanges[Publisher].receive(p.sockets[Publisher], request, testLinkAddr)
	if _, ok := p.result(Publisher); ok || p.exchanges[Publisher].psk.key != current {
		t.Fatal("replayed request replaced the key")
	}
}
