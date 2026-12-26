package peerrendezvous

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
)

// Both sides of a LAN Link can agree on a WireGuard preshared key, which keeps
// recorded tunnel traffic closed to a quantum computer. The publisher offers it
// with LinkOffer.PSKVersion. The dialer then sends an ephemeral ML-KEM-768
// encapsulation key and gets the ciphertext back:
//
//	dialer    -> publisher  pskRequest | offer ID(16) | dialer key(32) | encapsulation key(1184)
//	publisher -> dialer     pskReply   | encapsulation key ID(16) | ciphertext(1088)
//
// The publisher installs the key before it replies, and the dialer uses the
// offer only once it has the key. A side that restarted has lost the key, so
// the dialer keeps naming it:
//
//	dialer    -> publisher  pskStatus  | challenge(16) | key ID(16)
//	publisher -> dialer     pskUnknown | challenge(16)
//
// Peers that predate the messages pass them to WireGuard, which drops them.
const (
	linkPSKMagic   = "YHQ1"
	linkPSKVersion = 1
	linkPSKLabel   = "yuhaiin-lan-link-wg-psk-v1"
)

const (
	pskRequest byte = iota + 1
	pskReply
	pskStatus
	pskUnknown
)

// linkPSKTimeout is how long a publisher keeps the preshared key for a dialer
// that asks for offers without naming the key: such a dialer was downgraded.
const linkPSKTimeout = 15 * time.Second

// linkPSKSlow is the number of unanswered requests after which a dialer warns.
const linkPSKSlow = 5

type linkPSK struct {
	key [32]byte
	id  [16]byte

	// Publisher. seen holds the encapsulation keys already used, so a replayed
	// request cannot replace the current key.
	seen     map[[32]byte]struct{}
	current  [32]byte
	reply    []byte
	ready    bool
	send     func()
	lastSeen time.Time

	// Dialer. offerID is the publisher session that holds key.
	offerID   [16]byte
	challenge [16]byte
	kem       *mlkem.DecapsulationKey768
	kemOffer  LinkOffer
	kemID     [16]byte
	attempts  int
}

func (x *LinkExchange) derivePSK(publisher, client [32]byte, shared, encapsulationKey, ciphertext []byte) (key [32]byte, id [16]byte, err error) {
	secret := append(bytes.Clone(x.token[:]), shared...)
	prk, err := hkdf.Extract(sha256.New, secret, nil)
	if err != nil {
		return key, id, err
	}
	transcript := sha256.New()
	transcript.Write(encapsulationKey)
	transcript.Write(ciphertext)
	info := string(publisher[:]) + string(client[:]) + string(transcript.Sum(nil))
	psk, err := hkdf.Expand(sha256.New, prk, linkPSKLabel+info, len(key))
	if err != nil {
		return key, id, err
	}
	name, err := hkdf.Expand(sha256.New, prk, linkPSKLabel+" id"+info, len(id))
	return [32]byte(psk), [16]byte(name), err
}

func (x *LinkExchange) sendPSK(s *Socket, peer net.Addr, role Role, kind byte, parts ...[]byte) {
	payload := append([]byte{kind}, bytes.Join(parts, nil)...)
	packet := x.seal(linkPSKMagic, role, payload)
	if peer == nil {
		_, _ = s.WriteTo(packet, nil)
		return
	}
	_, _ = s.PacketConn.WriteTo(packet, peer)
}

// receivePSK handles a decrypted message with linkPSKMagic. Called with mu held.
func (x *LinkExchange) receivePSK(s *Socket, peer *net.UDPAddr, payload []byte) {
	if len(payload) == 0 {
		return
	}
	kind, body := payload[0], payload[1:]
	switch {
	case x.role == Publisher && kind == pskRequest && len(body) == 16+32+mlkem.EncapsulationKeySize768:
		x.servePSK(s, peer, body)
	case x.role == Publisher && kind == pskStatus && len(body) == 32:
		x.psk.lastSeen = time.Now()
		if x.psk.key == [32]byte{} || [16]byte(body[16:]) != x.psk.id {
			x.sendPSK(s, peer, Publisher, pskUnknown, body[:16])
		}
	case x.role == Dialer && kind == pskReply && len(body) == 16+mlkem.CiphertextSize768:
		x.acceptPSK(body)
	case x.role == Dialer && kind == pskUnknown && len(body) == 16 && [16]byte(body) == x.psk.challenge:
		// The next offer starts a new key exchange.
		rand.Read(x.psk.challenge[:])
		x.psk.offerID = [16]byte{}
	}
}

func (x *LinkExchange) servePSK(s *Socket, peer *net.UDPAddr, body []byte) {
	client := [32]byte(body[16:48])
	if [16]byte(body) != x.offerID || client != x.remoteKey || client == [32]byte{} {
		return
	}
	encapsulationKey := body[48:]
	name := sha256.Sum256(encapsulationKey)
	if _, seen := x.psk.seen[name]; !seen {
		kem, err := mlkem.NewEncapsulationKey768(encapsulationKey)
		if err != nil {
			return
		}
		shared, ciphertext := kem.Encapsulate()
		key, id, err := x.derivePSK(x.localKey, client, shared, encapsulationKey, ciphertext)
		if err != nil {
			return
		}
		if x.psk.seen == nil {
			x.psk.seen = make(map[[32]byte]struct{})
		}
		x.psk.seen[name] = struct{}{}
		x.psk.current, x.psk.key, x.psk.id, x.psk.ready = name, key, id, false
		x.psk.reply = append(bytes.Clone(name[:16]), ciphertext...)
		x.publish(LinkOffer{PublicKey: client, PreSharedKey: key})
	} else if name != x.psk.current {
		return
	}
	x.psk.lastSeen = time.Now()
	reply := x.psk.reply
	x.psk.send = func() { x.sendPSK(s, peer, Publisher, pskReply, reply) }
	if x.psk.ready {
		x.psk.send()
	}
}

// PreSharedKeyInstalled reports that the publisher's tunnel uses key, which
// lets the dialer start using it.
func (x *LinkExchange) PreSharedKeyInstalled(key [32]byte) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.role != Publisher || key == [32]byte{} || key != x.psk.key || x.psk.ready {
		return
	}
	x.psk.ready = true
	if x.psk.send != nil {
		x.psk.send()
	}
}

// expirePSK drops the key of a dialer that no longer supports it. It runs when
// the dialer asks for the offer.
func (x *LinkExchange) expirePSK() {
	if x.psk.key == [32]byte{} || time.Since(x.psk.lastSeen) < linkPSKTimeout {
		return
	}
	log.Info("LAN Link client no longer negotiates a post-quantum preshared key")
	x.psk.key, x.psk.id, x.psk.current, x.psk.reply, x.psk.send = [32]byte{}, [16]byte{}, [32]byte{}, nil, nil
	x.publish(LinkOffer{PublicKey: x.remoteKey})
}

// publishOffer hands a verified offer to the tunnel, after the preshared key
// exchange when the publisher supports it. offerID names its session.
func (x *LinkExchange) publishOffer(s *Socket, offer LinkOffer, offerID [16]byte) {
	switch {
	case offer.PSKVersion < linkPSKVersion:
		// The offer is authenticated: nobody but the publisher can turn the
		// preshared key off.
		x.psk.key, x.psk.kem = [32]byte{}, nil
		x.publish(offer)
	case x.psk.key != [32]byte{} && x.psk.offerID == offerID:
		offer.PreSharedKey = x.psk.key
		x.publish(offer)
	default:
		if x.psk.kem == nil || x.psk.kemOffer.id != offerID {
			kem, err := mlkem.GenerateKey768()
			if err != nil {
				return
			}
			name := sha256.Sum256(kem.EncapsulationKey().Bytes())
			x.psk.kem, x.psk.kemID, x.psk.attempts = kem, [16]byte(name[:16]), 0
		}
		x.psk.kemOffer, x.psk.kemOffer.id = offer, offerID
		x.requestPSK(s)
	}
}

func (x *LinkExchange) requestPSK(s *Socket) {
	if x.psk.attempts++; x.psk.attempts == linkPSKSlow {
		log.Warn("LAN Link gateway does not answer the post-quantum key exchange; still trying")
	}
	x.sendPSK(s, nil, Dialer, pskRequest, x.psk.kemOffer.id[:], x.localKey[:], x.psk.kem.EncapsulationKey().Bytes())
}

func (x *LinkExchange) acceptPSK(body []byte) {
	if x.psk.kem == nil || [16]byte(body) != x.psk.kemID {
		return
	}
	shared, err := x.psk.kem.Decapsulate(body[16:])
	if err != nil {
		return
	}
	offer := x.psk.kemOffer
	key, id, err := x.derivePSK(offer.PublicKey, x.localKey, shared, x.psk.kem.EncapsulationKey().Bytes(), body[16:])
	if err != nil {
		return
	}
	x.psk.key, x.psk.id, x.psk.offerID, x.psk.kem = key, id, offer.id, nil
	log.Debug("LAN Link negotiated a post-quantum preshared key", "gateway", base64.StdEncoding.EncodeToString(offer.PublicKey[:]))
	offer.PreSharedKey = key
	x.publish(offer)
}
