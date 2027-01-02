package mschap

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestMSCHAPFromNTHashMatchesPassword(t *testing.T) {
	password := "yp_demo_secret_for_test"
	username := "alice"
	var authenticator, peer [ChallengeLen]byte
	for i := range authenticator {
		authenticator[i] = byte(i + 1)
		peer[i] = byte(0xf0 - i)
	}

	response := GenerateNTResponse(authenticator, peer, username, password)
	hash := NTPasswordHash(password)
	if got := GenerateNTResponseFromHash(authenticator, peer, username, hash); got != response {
		t.Fatal("NT response mismatch")
	}
	if got := AuthenticatorResponseFromHash(authenticator, peer, username, hash, response); got != AuthenticatorResponse(authenticator, peer, username, password, response) {
		t.Fatal("authenticator response mismatch")
	}
	if got := ClientHLAKFromHash(hash, response); got != ClientHLAK(password, response) {
		t.Fatal("SSTP binding key mismatch")
	}
}

// RFC 2759 section 9.2 and RFC 3079 section 3.5.3.
func TestRFCVectors(t *testing.T) {
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	authenticator := [ChallengeLen]byte(decode("5B5D7C7D7B3F2F3E3C2C602132262628"))
	peer := [ChallengeLen]byte(decode("21402324255E262A28295F2B3A337C7E"))
	response := GenerateNTResponse(authenticator, peer, "User", "clientPass")
	if !bytes.Equal(response[:], decode("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")) {
		t.Fatalf("NT response %X", response)
	}
	if got := AuthenticatorResponse(authenticator, peer, "User", "clientPass", response); got != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Fatal("authenticator response", got)
	}
	msk := EAPMSK(NTPasswordHash("clientPass"), response)
	if len(msk) != 64 || !bytes.Equal(msk[16:32], decode("8B7CDC149B993A1BA118CB153F56DCCB")) || !bytes.Equal(msk[32:], make([]byte, 32)) {
		t.Fatalf("MSK %X", msk)
	}
	hlak := ClientHLAK("clientPass", response)
	if !bytes.Equal(hlak[:16], msk[:16]) || !bytes.Equal(hlak[16:], msk[16:32]) {
		t.Fatal("the client sends with the key that the server receives with")
	}
}
