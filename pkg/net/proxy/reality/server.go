package reality

import (
	"context"
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"

	"github.com/Asutorufa/yuhaiin/pkg/net/dialer"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/xtls/reality"
	"golang.org/x/crypto/curve25519"
)

/*
Private key: CKr8-tipwbEwwDa97S3Rwqzs9L8AlcLOCZJah1zjLlw
Public key: SOW7P-17ibm_-kz-QUQwGGyitSbsa5wOmRGAigGvDH8
*/

type ServerConfig struct {
	Dest        string   `json:"dest"`
	ShortID     []string `json:"short_id,omitzero"`
	ServerName  []string `json:"server_name,omitzero"`
	PrivateKey  string   `json:"private_key"`
	MLDSA65Seed string   `json:"mldsa65_seed,omitzero"`
	Debug       bool     `json:"debug,omitzero"`
}

func ShortIDMap(s []string) (map[[8]byte]bool, error) {
	maps := make(map[[8]byte]bool, len(s))

	for _, v := range s {
		var id [8]byte
		length, err := hex.Decode(id[:], []byte(v))
		if err != nil {
			return nil, fmt.Errorf("decode hex failed: %w", err)
		}

		if length > 8 {
			return nil, fmt.Errorf("short id length is large than 8")
		}

		maps[id] = true
	}

	return maps, nil
}

func ServerNameMap(s []string) map[string]bool {
	maps := make(map[string]bool, len(s))

	for _, v := range s {
		maps[v] = true
	}

	return maps
}

func NewServer(config ServerConfig, ii netapi.Listener) (netapi.Listener, error) {
	var ids map[[8]byte]bool
	privateKey, err := parseX25519PrivateKey(config.PrivateKey)
	if err == nil {
		ids, err = ShortIDMap(config.ShortID)
	}
	if err != nil {
		return nil, err
	}

	mldsa65Key, err := parseMLDSA65PrivateKey(config.MLDSA65Seed)
	if err != nil {
		return nil, err
	}

	realityConfig := &reality.Config{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			addr, err := netapi.ParseAddress(network, address)
			if err != nil {
				return nil, err
			}
			return dialer.DialHappyEyeballsv2(ctx, addr)
		},
		Show:                   config.Debug,
		Type:                   "tcp",
		ShortIds:               ids,
		ServerNames:            ServerNameMap(config.ServerName),
		Dest:                   config.Dest,
		PrivateKey:             privateKey,
		Mldsa65Key:             mldsa65Key,
		SessionTicketsDisabled: true,
	}

	if mldsa65Key != nil {
		return netapi.NewListener(newMLDSAListener(ii, realityConfig), ii), nil
	}

	lis := reality.NewListener(ii, realityConfig)

	return netapi.NewListener(lis, ii), nil
}

// GenerateMLDSA65Seed returns a new ML-DSA-65 private key seed.
func GenerateMLDSA65Seed() string {
	seed := make([]byte, mldsa.PrivateKeySize)
	rand.Read(seed)
	return base64.RawURLEncoding.EncodeToString(seed)
}

// MLDSA65Verify returns the public key of an ML-DSA-65 seed, in the form a
// client takes as mldsa65_verify. An empty seed has an empty key.
func MLDSA65Verify(seed string) (string, error) {
	key, err := parseMLDSA65PrivateKey(seed)
	if err != nil || key == nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func parseX25519PrivateKey(encodedKey string) (*ecdh.PrivateKey, error) {
	rawKey, err := base64.RawURLEncoding.DecodeString(encodedKey)
	if err != nil {
		return nil, fmt.Errorf("decode private_key: %w", err)
	}

	key, err := ecdh.X25519().NewPrivateKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("invalid private_key: %w", err)
	}
	return key, nil
}

func parseMLDSA65PrivateKey(encodedSeed string) (*mldsa.PrivateKey, error) {
	if encodedSeed == "" {
		return nil, nil
	}

	seed, err := base64.RawURLEncoding.DecodeString(encodedSeed)
	if err != nil {
		return nil, fmt.Errorf("decode mldsa65 seed: %w", err)
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("invalid mldsa65 seed length: got %d, want %d", len(seed), mldsa.PrivateKeySize)
	}

	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("create mldsa65 private key: %w", err)
	}
	return key, nil
}

func GenerateKey() (string, string, error) {
	privateKey := make([]byte, curve25519.ScalarSize)
	if _, err := rand.Read(privateKey); err != nil {
		return "", "", err
	}

	// Modify random bytes using algorithm described at:
	// https://cr.yp.to/ecdh.html.
	privateKey[0] &= 248
	privateKey[31] &= 127
	privateKey[31] |= 64

	publicKey, err := curve25519.X25519(privateKey, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}

	return base64.RawURLEncoding.EncodeToString(privateKey), base64.RawURLEncoding.EncodeToString(publicKey), nil
}
