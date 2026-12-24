package ike

import (
	"crypto/mlkem"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/ikev2/payload"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/ikev2/transform"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/vlog"
)

// testResponder is a minimal PSK responder. It covers only what an initiator
// needs to finish IKE_SA_INIT, IKE_INTERMEDIATE and IKE_AUTH.
type testResponder struct {
	// addke accepts proposals with the ML-KEM-768 additional key exchange. When
	// false, such proposals are rejected as RFC 7296 section 3.3.6 requires
	// from a server that does not know the transform type.
	addke bool
	// intermediate advertises INTERMEDIATE_EXCHANGE_SUPPORTED.
	intermediate bool
	// silentDowngrade picks a proposal with ADDKE1 but omits it in the answer.
	silentDowngrade bool

	offered []payload.Proposal
	kem     bool
	err     error
}

var testPSK = []byte("test-psk")

func hasADDKE(p payload.Proposal) bool {
	return slices.ContainsFunc(p.Transforms, func(t payload.Transform) bool { return t.Type == payload.TransformADDKE1 })
}

func (r *testResponder) serve(initConn, nattConn *net.UDPConn) error {
	buf := make([]byte, 65535)
	n, peer, err := initConn.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	req := slices.Clone(buf[:n])
	msg, err := payload.ParseMessage(req)
	if err != nil {
		return err
	}
	sa, err := payload.ParseSA(msg.Find(payload.TypeSA).Body)
	if err != nil {
		return err
	}
	r.offered = sa.Proposals

	spiI, spiR := msg.Header.InitiatorSPI, newIKESPI()
	send := func(b *payload.Builder) ([]byte, error) {
		chain := b.Bytes()
		hdr := payload.Header{
			InitiatorSPI: spiI, ResponderSPI: spiR, NextPayload: b.FirstType(), Version: 0x20,
			ExchangeType: payload.IKE_SA_INIT, Flags: payload.FlagResponse, Length: uint32(payload.HeaderLen + len(chain)),
		}
		resp := append(hdr.Marshal(nil), chain...)
		_, err := initConn.WriteToUDP(resp, peer)
		return resp, err
	}

	index := slices.IndexFunc(sa.Proposals, func(p payload.Proposal) bool {
		return r.addke || r.silentDowngrade || !hasADDKE(p)
	})
	if index < 0 {
		b := payload.NewBuilder()
		b.Add(payload.TypeNotify, false, payload.MarshalNotify(payload.NotifyPayload{Type: payload.NoProposalChosen}))
		_, err := send(b)
		return err
	}
	chosen := sa.Proposals[index]
	suite, accepted, err := SelectIKESuite(payload.SAPayload{Proposals: []payload.Proposal{chosen}})
	if err != nil {
		return err
	}
	addke := r.addke && hasADDKE(chosen)
	if addke {
		accepted.Transforms = append(accepted.Transforms, payload.Transform{Type: payload.TransformADDKE1, ID: payload.MLKEM768})
	}

	ke, err := payload.ParseKE(msg.Find(payload.TypeKE).Body)
	if err != nil {
		return err
	}
	dh, err := transform.DH(ke.Group)
	if err != nil {
		return err
	}
	pub, err := dh.Generate()
	if err != nil {
		return err
	}
	shared, err := dh.ComputeSecret(ke.KeyData)
	if err != nil {
		return err
	}
	ni, nr := payload.ParseNonce(msg.Find(payload.TypeNonce).Body), mustNonce(32)
	b := payload.NewBuilder()
	b.Add(payload.TypeSA, false, payload.MarshalSA(payload.SAPayload{Proposals: []payload.Proposal{accepted}}))
	b.Add(payload.TypeKE, false, payload.MarshalKE(payload.KEPayload{Group: ke.Group, KeyData: pub}))
	b.Add(payload.TypeNonce, false, payload.MarshalNonce(nr))
	if r.intermediate {
		addIntermediateNotify(b)
	}
	resp, err := send(b)
	if err != nil {
		return err
	}
	_, keys := DeriveIKEKeys(suite.PRF, shared, ni, nr, spiI, spiR, suite.encKeyLen(), suite.integKeyLen())

	var intAuthI, intAuthR []byte
	for {
		n, peer, err := nattConn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		raw := slices.Clone(buf[4:n]) // strip the non-ESP marker
		hdr, err := payload.ParseHeader(raw)
		if err != nil {
			return err
		}
		inners, err := decryptAndParseInners(raw, hdr, suite, keys, dirInitiatorToResponder)
		if err != nil {
			return err
		}
		out := payload.NewBuilder()
		next := keys
		switch hdr.ExchangeType {
		case payload.IKE_INTERMEDIATE:
			ke, err := payload.ParseKE(findInner(inners, payload.TypeKE).Body)
			if err != nil {
				return err
			}
			ek, err := mlkem.NewEncapsulationKey768(ke.KeyData)
			if err != nil {
				return err
			}
			kemShared, ciphertext := ek.Encapsulate()
			plain, err := reencodeInners(inners)
			if err != nil {
				return err
			}
			intAuthI = chainIntAuth(suite.PRF, keys.SKpi, intAuthI, intAuthBlob(hdr, inners[0].Type, plain))
			out.Add(payload.TypeKE, false, payload.MarshalKE(payload.KEPayload{Group: ke.Group, KeyData: ciphertext}))
			next = rekeyFromAdditionalExchange(suite, keys, kemShared, ni, nr, spiI, spiR)
			r.kem = true
		case payload.IKE_AUTH:
			intAuth := finalIntAuth(intAuthI, intAuthR, hdr.MessageID)
			auth, err := payload.ParseAuth(findInner(inners, payload.TypeAUTH).Body)
			if err != nil {
				return err
			}
			if err := verifyPeerPSKAuth(suite.PRF, testPSK, req, nr, keys.SKpi, findInner(inners, payload.TypeIDi).Body, intAuth, auth.Data); err != nil {
				return err
			}
			id := idPayloadBody(FQDNIdentity("server.example"))
			out.Add(payload.TypeIDr, false, id)
			out.Add(payload.TypeAUTH, false, payload.MarshalAuth(payload.AuthPayload{
				Method: payload.AuthSharedKeyMIC, Data: computePSKAuth(suite.PRF, testPSK, resp, ni, keys.SKpr, id, intAuth),
			}))
			out.Add(payload.TypeCP, false, payload.MarshalCP(payload.CPPayload{Type: payload.CFGReply, Attrs: []payload.CFGAttr{
				{Type: payload.CFGInternalIP4Address, Value: []byte{10, 0, 0, 2}},
			}}))
			out.Add(payload.TypeSA, false, payload.MarshalSA(payload.SAPayload{Proposals: DefaultESPProposals([]byte{1, 2, 3, 4})[:1]}))
		default:
			return errors.New("unexpected exchange " + hdr.ExchangeType.String())
		}
		respHdr := payload.Header{
			InitiatorSPI: spiI, ResponderSPI: spiR, Version: 0x20,
			ExchangeType: hdr.ExchangeType, Flags: payload.FlagResponse, MessageID: hdr.MessageID,
		}
		if hdr.ExchangeType == payload.IKE_INTERMEDIATE {
			intAuthR = chainIntAuth(suite.PRF, keys.SKpr, intAuthR, intAuthBlob(respHdr, out.FirstType(), out.Bytes()))
		}
		pkt, err := buildEncryptedMessage(respHdr, suite, keys, dirResponderToInitiator, out.FirstType(), out.Bytes())
		if err != nil {
			return err
		}
		if _, err := nattConn.WriteToUDP(append(make([]byte, 4), pkt...), peer); err != nil {
			return err
		}
		if hdr.ExchangeType == payload.IKE_AUTH {
			return nil
		}
		keys = next
	}
}

func connectTestResponder(t *testing.T, r *testResponder, configure func(*ClientConfig)) (string, error) {
	t.Helper()
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	initConn, nattConn := listen(), listen()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := r.serve(initConn, nattConn); !errors.Is(err, net.ErrClosed) {
			r.err = err
		}
	}()
	var logs strings.Builder
	cfg := ClientConfig{
		ServerHost: "127.0.0.1", ServerPort: initConn.LocalAddr().(*net.UDPAddr).Port,
		NATTPort: nattConn.LocalAddr().(*net.UDPAddr).Port,
		PSK:      testPSK, LocalID: FQDNIdentity("client.example"),
		Logger: vlog.From(slog.New(slog.NewTextHandler(&logs, nil))),
	}
	configure(&cfg)
	client := NewClient(cfg)
	start := time.Now()
	_, err := client.Connect()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("handshake took %v", elapsed)
	}
	_ = client.Close()
	_ = initConn.Close()
	_ = nattConn.Close()
	<-done
	if r.err != nil {
		t.Fatalf("responder: %v", r.err)
	}
	return logs.String(), err
}

func TestPostQuantumKeyExchange(t *testing.T) {
	prefer := func(c *ClientConfig) { c.PostQuantum = true }
	require := func(c *ClientConfig) { c.RequirePostQuantum = true }
	off := func(*ClientConfig) {}
	capable := testResponder{addke: true, intermediate: true}
	for _, tt := range []struct {
		name      string
		responder testResponder
		configure func(*ClientConfig)
		kem       bool
		warn      bool
		declined  bool
	}{
		{name: "prefer with capable server", responder: capable, configure: prefer, kem: true},
		{name: "prefer with legacy server", configure: prefer, warn: true},
		{name: "prefer with server that drops ADDKE", responder: testResponder{silentDowngrade: true}, configure: prefer, warn: true},
		{name: "require with capable server", responder: capable, configure: require, kem: true},
		{name: "require with legacy server", configure: require, declined: true},
		{name: "require with server that drops ADDKE", responder: testResponder{silentDowngrade: true, intermediate: true}, configure: require, declined: true},
		{name: "require without intermediate support", responder: testResponder{addke: true}, configure: require, declined: true},
		{name: "off with capable server", responder: capable, configure: off},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := tt.responder
			logs, err := connectTestResponder(t, &r, tt.configure)
			if tt.declined {
				if !errors.Is(err, ErrPostQuantumDeclined) {
					t.Fatalf("Connect error = %v, want ErrPostQuantumDeclined", err)
				}
				if slices.ContainsFunc(r.offered, func(p payload.Proposal) bool { return !hasADDKE(p) }) {
					t.Error("strict mode offered a classical proposal")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if r.kem != tt.kem {
				t.Errorf("ML-KEM exchange ran = %v, want %v", r.kem, tt.kem)
			}
			if got := strings.Contains(logs, "server declined the post-quantum"); got != tt.warn {
				t.Errorf("fallback warning = %v, want %v", got, tt.warn)
			}
			for i, p := range r.offered {
				if int(p.Num) != i+1 {
					t.Errorf("proposal %d has number %d", i, p.Num)
				}
			}
		})
	}
}
