package tls

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
)

func runTLSHandshake(t *testing.T, serverCfg, clientCfg *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		srv := tls.Server(sConn, serverCfg)
		serverErr <- srv.Handshake()
	}()

	cli := tls.Client(cConn, clientCfg)
	err := cli.Handshake()
	if err != nil {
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
