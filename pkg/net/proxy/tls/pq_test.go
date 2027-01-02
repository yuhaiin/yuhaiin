package tls

import (
	"bytes"
	"crypto/hpke"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	"github.com/Asutorufa/yuhaiin/pkg/log"
)

func runTLSHandshake(t *testing.T, serverCfg, clientCfg *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	// Both sides can write at once during a HelloRetryRequest, which deadlocks
	// on an unbuffered net.Pipe.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	cConn, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cConn.Close()
	sConn, err := lis.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer sConn.Close()
	deadline := time.Now().Add(10 * time.Second)
	_, _ = cConn.SetDeadline(deadline), sConn.SetDeadline(deadline)

	serverErr := make(chan error, 1)
	go func() {
		srv := tls.Server(sConn, serverCfg)
		serverErr <- srv.Handshake()
	}()

	cli := tls.Client(cConn, clientCfg)
	if err := cli.Handshake(); err != nil {
		_ = cConn.Close()
		if er := <-serverErr; er != nil {
			t.Log(err)
		}
		return tls.ConnectionState{}, err
	}
	if serr := <-serverErr; serr != nil {
		return tls.ConnectionState{}, serr
	}
	return cli.ConnectionState(), nil
}

// A saved ML-DSA CA keeps working, and issues ML-DSA leaves even when the
// caller prefers another leaf algorithm.
func TestTLSAutoLeafAlgorithm(t *testing.T) {
	for _, tt := range []struct {
		ca, want string
		leaf     x509.PublicKeyAlgorithm
	}{
		{ca: cert.KeyAlgorithmRSA, want: cert.KeyAlgorithmRSA},
		{ca: cert.KeyAlgorithmRSA, leaf: x509.ECDSA, want: cert.KeyAlgorithmECDSA},
		{ca: cert.KeyAlgorithmECDSA, want: cert.KeyAlgorithmECDSA},
		{ca: cert.KeyAlgorithmMLDSA65, leaf: x509.ECDSA, want: cert.KeyAlgorithmMLDSA65},
	} {
		ca, err := cert.GenerateCaWithAlgorithm(tt.ca)
		if err != nil {
			t.Fatal(err)
		}
		caPEM, _ := ca.CertBytes()
		caKey, _ := ca.PrivateKeyBytes()
		server, err := NewTLSAutoConfig(contractinbound.TLSAutoTransport{CACertBase64: caPEM, CAKeyBase64: caKey, ServerNames: []string{"a.example"}}, tt.leaf)
		if err != nil {
			t.Fatal(err)
		}
		state, err := runTLSHandshake(t, server, ParseTLSConfig(TLSConfig{ServerNames: []string{"a.example"}, CACert: caPEM}))
		if err != nil {
			t.Fatalf("%s: %v", tt.ca, err)
		}
		if got := cert.DetectKeyAlgorithm(state.PeerCertificates[0].PublicKey); got != tt.want {
			t.Errorf("%s CA with leaf %v issued %s, want %s", tt.ca, tt.leaf, got, tt.want)
		}
	}
}

// One ca_cert bundle trusts both the old and the new CA during a rotation.
func TestClientCABundle(t *testing.T) {
	var bundle []byte
	var servers []*tls.Config
	for range 2 {
		ca, err := cert.GenerateCa()
		if err != nil {
			t.Fatal(err)
		}
		caPEM, _ := ca.CertBytes()
		bundle = append(bundle, caPEM...)
		servers = append(servers, TlsAutoConfig(ca, nil, []string{"a.example"}))
	}
	for _, server := range servers {
		if _, err := runTLSHandshake(t, server, ParseTLSConfig(TLSConfig{ServerNames: []string{"a.example"}, CACert: bundle})); err != nil {
			t.Fatal(err)
		}
	}
}

// Earlier versions could generate an ECH key with the hybrid KEM. A saved one
// keeps working.
func TestSavedHybridECHConfig(t *testing.T) {
	kem := hpke.MLKEM768X25519()
	key, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	echCfg, err := ECHConfigSpec{
		Version: 0xfe0d, ID: 7, KEM: kem.ID(), PublicKey: key.PublicKey().Bytes(),
		CipherSuites:      []CipherSuite{{KDF: 0x0001, AEAD: 0x0003}},
		MaximumNameLength: 32, PublicName: []byte("outer.example.com"),
	}.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	echList, err := ECHConfigList([]ECHConfig{echCfg})
	if err != nil {
		t.Fatalf("ECHConfigList: %v", err)
	}
	ca, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmECDSA)
	if err != nil {
		t.Fatalf("GenerateCa: %v", err)
	}
	caPEM, _ := ca.CertBytes()
	caKey, _ := ca.PrivateKeyBytes()
	srvCfg, err := NewTLSAutoConfig(contractinbound.TLSAutoTransport{
		CACertBase64: caPEM,
		CAKeyBase64:  caKey,
		ServerNames:  []string{"inner.example.com", "outer.example.com"},
		ECH:          &contractinbound.ECHConfig{Enabled: true, ConfigBase64: echCfg, PrivateKeyBase64: privBytes},
	}, x509.UnknownPublicKeyAlgorithm)
	if err != nil {
		t.Fatalf("NewTLSAutoConfig(PQ ECH): %v", err)
	}
	cliCfg := ParseTLSConfig(TLSConfig{
		ServerNames: []string{"inner.example.com"},
		CACert:      caPEM,
		ECHConfig:   echList,
	})
	state, err := runTLSHandshake(t, srvCfg, cliCfg)
	if err != nil {
		t.Fatalf("PQ ECH handshake failed: %v", err)
	}
	if !state.ECHAccepted {
		t.Fatalf("expected ECHAccepted=true with MLKEM768-X25519 ECH")
	}
}

func TestHybridKeyExchangeWithFallback(t *testing.T) {
	ca, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmECDSA)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := ca.CertBytes()
	caKey, _ := ca.PrivateKeyBytes()
	classical := []tls.CurveID{tls.X25519, tls.CurveP256}
	for _, tt := range []struct {
		name     string
		version  uint16
		curves   []tls.CurveID
		fallback bool
	}{
		{name: "hybrid server", version: tls.VersionTLS13},
		{name: "classical TLS 1.3 server", version: tls.VersionTLS13, curves: classical, fallback: true},
		{name: "TLS 1.2 server", version: tls.VersionTLS12, fallback: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, err := NewTLSAutoConfig(contractinbound.TLSAutoTransport{CACertBase64: caPEM, CAKeyBase64: caKey, ServerNames: []string{"pq.example.com"}}, x509.UnknownPublicKeyAlgorithm)
			if err != nil {
				t.Fatal(err)
			}
			server.MaxVersion, server.CurvePreferences = tt.version, tt.curves
			var logs bytes.Buffer
			previous := slog.Default().Handler()
			log.SetDefault(slog.NewTextHandler(&logs, nil))
			t.Cleanup(func() { log.SetDefault(previous) })
			client := ParseTLSConfig(TLSConfig{ServerNames: []string{"pq.example.com"}, CACert: caPEM})
			for range 2 {
				state, err := runTLSHandshake(t, server, client)
				if err != nil {
					t.Fatal(err)
				}
				if hybrid := state.CurveID == tls.X25519MLKEM768; hybrid == tt.fallback {
					t.Fatalf("negotiated %v", state.CurveID)
				}
			}
			// The server's config logs too; only the client's carries the name.
			want := 0
			if tt.fallback {
				want = 1
			}
			if got := strings.Count(logs.String(), "server_name=pq.example.com"); got > 2 || (got > 0) != (want > 0) {
				t.Fatalf("fallback logged %d times:\n%s", got, logs.String())
			}
		})
	}
}

func TestLogPQFallbackKeepsVerification(t *testing.T) {
	want := errors.New("rejected")
	cfg := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { return want }}
	LogPQFallback(cfg)
	if err := cfg.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, want) {
		t.Fatalf("VerifyConnection = %v", err)
	}
}

func TestPQFallbackLog(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default().Handler()
	log.SetDefault(slog.NewTextHandler(&logs, nil))
	t.Cleanup(func() { log.SetDefault(previous) })
	var hybrid, unreported, classical, rsa PQFallbackLog
	hybrid.LogTLS("hybrid", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768})
	unreported.LogTLS("unreported", tls.ConnectionState{Version: tls.VersionTLS13})
	if logs.Len() != 0 {
		t.Fatalf("unexpected report: %s", logs.String())
	}
	for range 3 {
		classical.LogTLS("classical", tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519})
	}
	rsa.LogTLS("rsa", tls.ConnectionState{Version: tls.VersionTLS12})
	if got := strings.Count(logs.String(), "protocol="); got != 2 {
		t.Fatalf("logged %d times: %s", got, logs.String())
	}
}
