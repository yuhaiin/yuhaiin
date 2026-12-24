package tls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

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

func TestApplyPQPolicy(t *testing.T) {
	ca, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmECDSA)
	if err != nil {
		t.Fatalf("GenerateCaWithAlgorithm: %v", err)
	}
	caPEM, _ := ca.CertBytes()
	caKey, _ := ca.PrivateKeyBytes()

	t.Run("require succeeds with PQ TLS 1.3 server", func(t *testing.T) {
		srvCfg, err := NewTLSAutoConfig(TlsAutoServerConfig{
			CACert:      caPEM,
			CAKey:       caKey,
			ServerNames: []string{"pq.example.com"},
			PQMode:      PQModeRequire,
		})
		if err != nil {
			t.Fatalf("NewTLSAutoConfig: %v", err)
		}
		cliCfg := ParseTLSConfig(TLSConfig{
			Enable:      true,
			ServerNames: []string{"pq.example.com"},
			CACert:      [][]byte{caPEM},
			PQMode:      PQModeRequire,
		})
		state, err := runTLSHandshake(t, srvCfg, cliCfg)
		if err != nil {
			t.Fatalf("handshake failed: %v", err)
		}
		if state.Version != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3, got %x", state.Version)
		}
		if state.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("expected X25519MLKEM768, got %v", state.CurveID)
		}
	})

	t.Run("require rejects classical-only TLS 1.3 server", func(t *testing.T) {
		srvCfg, err := NewTLSAutoConfig(TlsAutoServerConfig{
			CACert:      caPEM,
			CAKey:       caKey,
			ServerNames: []string{"pq.example.com"},
		})
		if err != nil {
			t.Fatalf("NewTLSAutoConfig: %v", err)
		}
		srvCfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}

		cliCfg := ParseTLSConfig(TLSConfig{
			Enable:      true,
			ServerNames: []string{"pq.example.com"},
			CACert:      [][]byte{caPEM},
			PQMode:      PQModeRequire,
		})
		if _, err := runTLSHandshake(t, srvCfg, cliCfg); err == nil {
			t.Fatalf("expected handshake to fail against classical-only server in require mode")
		}
	})

	t.Run("prefer falls back cleanly to classical-only server", func(t *testing.T) {
		srvCfg, err := NewTLSAutoConfig(TlsAutoServerConfig{
			CACert:      caPEM,
			CAKey:       caKey,
			ServerNames: []string{"pq.example.com"},
		})
		if err != nil {
			t.Fatalf("NewTLSAutoConfig: %v", err)
		}
		srvCfg.CurvePreferences = []tls.CurveID{tls.X25519}

		cliCfg := ParseTLSConfig(TLSConfig{
			Enable:      true,
			ServerNames: []string{"pq.example.com"},
			CACert:      [][]byte{caPEM},
			PQMode:      PQModePrefer,
		})
		if _, err := runTLSHandshake(t, srvCfg, cliCfg); err != nil {
			t.Fatalf("expected prefer mode to fall back cleanly: %v", err)
		}
	})
}

func TestMultiCATLSAutoSelection(t *testing.T) {
	ecdsaCA, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmECDSA)
	if err != nil {
		t.Fatalf("GenerateCaWithAlgorithm(ecdsa): %v", err)
	}
	mldsaCA, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmMLDSA65)
	if err != nil {
		t.Fatalf("GenerateCaWithAlgorithm(mldsa65): %v", err)
	}

	ecdsaCert, _ := ecdsaCA.CertBytes()
	ecdsaKey, _ := ecdsaCA.PrivateKeyBytes()
	mldsaCert, _ := mldsaCA.CertBytes()
	mldsaKey, _ := mldsaCA.PrivateKeyBytes()

	srvCfg, err := NewTLSAutoConfig(TlsAutoServerConfig{
		CACert: ecdsaCert,
		CAKey:  ecdsaKey,
		AdditionalCAs: []TlsAutoCA{
			{CACert: mldsaCert, CAKey: mldsaKey},
		},
		ServerNames: []string{"dual.example.com"},
	})
	if err != nil {
		t.Fatalf("NewTLSAutoConfig: %v", err)
	}

	// Client advertising MLDSA65 gets ML-DSA-65 certificate.
	pqCert, err := srvCfg.GetCertificate(&tls.ClientHelloInfo{
		ServerName:       "dual.example.com",
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.MLDSA65},
	})
	if err != nil {
		t.Fatalf("GetCertificate(PQ): %v", err)
	}
	if got := cert.DetectKeyAlgorithm(pqCert.Leaf.PublicKey); got != cert.KeyAlgorithmMLDSA65 {
		t.Fatalf("expected ML-DSA-65 leaf for PQ client, got %s", got)
	}

	// Legacy client advertising only ECDSA gets ECDSA certificate.
	legacyCert, err := srvCfg.GetCertificate(&tls.ClientHelloInfo{
		ServerName:       "dual.example.com",
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	})
	if err != nil {
		t.Fatalf("GetCertificate(legacy): %v", err)
	}
	if got := cert.DetectKeyAlgorithm(legacyCert.Leaf.PublicKey); got != cert.KeyAlgorithmECDSA {
		t.Fatalf("expected ECDSA leaf for legacy client, got %s", got)
	}

	// End-to-end handshake trusting both CAs works cleanly.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ecdsaCert)
	roots.AppendCertsFromPEM(mldsaCert)
	if _, err := runTLSHandshake(t, srvCfg, &tls.Config{
		ServerName: "dual.example.com",
		RootCAs:    roots,
	}); err != nil {
		t.Fatalf("dual-CA handshake failed: %v", err)
	}
}

func TestNewECHConfigWithPQLandmark(t *testing.T) {
	privBytes, echCfg, err := NewECHConfigWithKEM(7, []byte("outer.example.com"), true)
	if err != nil {
		t.Fatalf("NewECHConfigWithKEM(pq=true): %v", err)
	}
	spec, err := echCfg.Spec()
	if err != nil {
		t.Fatalf("echCfg.Spec: %v", err)
	}
	if spec.KEM != 0x647a {
		t.Fatalf("expected MLKEM768-X25519 KEM 0x647a, got 0x%04x", spec.KEM)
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
	srvCfg, err := NewTLSAutoConfig(TlsAutoServerConfig{
		CACert:      caPEM,
		CAKey:       caKey,
		ServerNames: []string{"inner.example.com", "outer.example.com"},
		ECH:         TlsAutoECH{Enable: true, Config: echCfg, PrivateKey: privBytes},
	})
	if err != nil {
		t.Fatalf("NewTLSAutoConfig(PQ ECH): %v", err)
	}
	cliCfg := ParseTLSConfig(TLSConfig{
		Enable:      true,
		ServerNames: []string{"inner.example.com"},
		CACert:      [][]byte{caPEM},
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

func TestApplyPQPolicyModes(t *testing.T) {
	ca, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmECDSA)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := ca.CertBytes()
	caKey, _ := ca.PrivateKeyBytes()
	classical := []tls.CurveID{tls.X25519, tls.CurveP256}
	for _, tt := range []struct {
		name     string
		mode     string
		version  uint16
		curves   []tls.CurveID
		fail     bool
		fallback bool
	}{
		{name: "empty with PQ server", version: tls.VersionTLS13},
		{name: "prefer with PQ server", mode: PQModePrefer, version: tls.VersionTLS13},
		{name: "require with PQ server", mode: PQModeRequire, version: tls.VersionTLS13},
		{name: "empty with classical TLS 1.3", version: tls.VersionTLS13, curves: classical, fallback: true},
		{name: "prefer with TLS 1.2", mode: PQModePrefer, version: tls.VersionTLS12, fallback: true},
		{name: "require with TLS 1.2", mode: PQModeRequire, version: tls.VersionTLS12, fail: true},
		{name: "require with classical TLS 1.3", mode: PQModeRequire, version: tls.VersionTLS13, curves: classical, fail: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, err := NewTLSAutoConfig(TlsAutoServerConfig{CACert: caPEM, CAKey: caKey, ServerNames: []string{"pq.example.com"}})
			if err != nil {
				t.Fatal(err)
			}
			server.MaxVersion, server.CurvePreferences = tt.version, tt.curves
			var logs bytes.Buffer
			previous := slog.Default().Handler()
			log.SetDefault(slog.NewTextHandler(&logs, nil))
			t.Cleanup(func() { log.SetDefault(previous) })
			client := ParseTLSConfig(TLSConfig{Enable: true, ServerNames: []string{"pq.example.com"}, CACert: [][]byte{caPEM}, PQMode: tt.mode})
			for range 2 {
				state, err := runTLSHandshake(t, server, client)
				if tt.fail {
					if err == nil {
						t.Fatalf("negotiated %v over %x", state.CurveID, state.Version)
					}
					continue
				}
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

func TestApplyPQPolicyKeepsVerification(t *testing.T) {
	want := errors.New("rejected")
	cfg := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { return want }}
	ApplyPQPolicy(cfg, PQModePrefer)
	if err := cfg.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, want) {
		t.Fatalf("VerifyConnection = %v", err)
	}
}

func TestClientRejectsUnknownPQMode(t *testing.T) {
	if _, err := NewClient(TLSConfig{Enable: true, PQMode: "requre"}, nil); err == nil {
		t.Fatal("unknown pq_mode accepted")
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
