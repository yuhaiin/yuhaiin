package reality

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/fixed"
	realitytls "github.com/xtls/reality"
)

// testDecoy serves TLS 1.3 with a certificate of roughly certificateSize bytes.
func testDecoy(t *testing.T, certificateSize int, curves ...tls.CurveID) string {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Random bytes: the decoy must not shrink under certificate compression.
	filler := make([]byte, certificateSize)
	rand.Read(filler)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, Value: filler}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	decoy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	decoy.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, CurvePreferences: curves,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
	}
	decoy.StartTLS()
	t.Cleanup(decoy.Close)
	return decoy.Listener.Addr().String()
}

func TestRealityPostQuantum(t *testing.T) {
	seed := GenerateMLDSA65Seed()
	verify, err := MLDSA65Verify(seed)
	if err != nil {
		t.Fatal(err)
	}
	otherVerify, err := MLDSA65Verify(GenerateMLDSA65Seed())
	if err != nil {
		t.Fatal(err)
	}
	const large, small = 4000, 0
	for _, tt := range []struct {
		name    string
		decoy   int
		curves  []tls.CurveID
		seed    string
		verify  string
		require bool
		wantErr error
		refused bool
	}{
		{name: "legacy client and server", decoy: small},
		{name: "legacy client with ML-DSA server", decoy: large, seed: seed},
		{name: "legacy client with ML-DSA server and small decoy", decoy: small, seed: seed},
		{name: "verified", decoy: large, seed: seed, verify: verify},
		{name: "verified and required", decoy: large, seed: seed, verify: verify, require: true},
		{name: "verified over a classical key exchange", decoy: large, curves: []tls.CurveID{tls.X25519}, seed: seed, verify: verify},
		{
			name: "required over a classical key exchange", decoy: large, curves: []tls.CurveID{tls.X25519},
			seed: seed, verify: verify, require: true, wantErr: errRealityClassicalKex,
		},
		{name: "server without a seed", decoy: large, verify: verify, refused: true},
		{name: "server with a small decoy", decoy: small, seed: seed, verify: verify, refused: true},
		{name: "wrong verification key", decoy: large, seed: seed, verify: otherVerify, refused: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := realityEcho(t, testDecoy(t, tt.decoy, tt.curves...), tt.seed, Config{MLDSA65Verify: tt.verify, RequirePQ: tt.require})
			if tt.refused {
				if err == nil {
					t.Fatal("client accepted an unverified server")
				}
				return
			}
			if tt.wantErr == nil && err != nil {
				t.Fatal(err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func realityEcho(t *testing.T, decoy, seed string, config Config) error {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := fixed.NewServer(fixed.ServerConfig{Host: "127.0.0.1:0", Control: fixed.ControlDisableUDP})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inner.Close() })
	lis, err := NewServer(ServerConfig{
		Dest: decoy, ShortID: []string{"123456"}, ServerName: []string{"example.com"},
		PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()), MLDSA65Seed: seed,
	}, inner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	awaitDecoyDetection(t, decoy)
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	dialer, err := fixed.NewClient(fixed.Config{Host: "127.0.0.1", Port: int32(inner.Addr().(*net.TCPAddr).Port)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	config.ServerName, config.ShortID = "example.com", "123456"
	config.PublicKey = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	client, err := NewClient(config, dialer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := client.Conn(ctx, netapi.EmptyAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	_, err = io.ReadFull(conn, make([]byte, 4))
	return err
}

// awaitDecoyDetection skips the library's five-second polling loop.
func awaitDecoyDetection(t *testing.T, decoy string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for alpn := range 3 {
		for {
			value, _ := realitytls.GlobalPostHandshakeRecordsLens.Load(decoy + " example.com " + strconv.Itoa(alpn))
			if _, ok := value.([]int); ok {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("local REALITY decoy initialization timed out")
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func TestRequirePQNeedsVerificationKey(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	if _, err := NewClient(Config{PublicKey: public, RequirePQ: true}, nil); err == nil {
		t.Fatal("require_pq without mldsa65_verify accepted")
	}
}

func TestMLDSARoom(t *testing.T) {
	for _, tt := range []struct {
		name     string
		records  []int
		tooSmall bool
		wantErr  bool
	}{
		{name: "no records", wantErr: true},
		{name: "separate records", records: []int{32, 4096, 280, 74}},
		{name: "separate records with a short certificate", records: []int{32, 2000, 280, 74}, tooSmall: true},
		{name: "one record", records: []int{4200}},
		{name: "one short record", records: []int{2500}, tooSmall: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := mldsaRoom(tt.records)
			if errors.Is(err, errDecoyTooSmall) != tt.tooSmall || (err != nil) != (tt.tooSmall || tt.wantErr) {
				t.Fatalf("mldsaRoom = %v", err)
			}
		})
	}
}
