package hysteria2

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	"github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/fixed"
	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
)

func TestMultiCAHysteria2MLDSAAndLegacyCA(t *testing.T) {
	rsaCA, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmRSA)
	if err != nil {
		t.Fatal(err)
	}
	pqCA, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	rsaCert, err := rsaCA.CertBytes()
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsaCA.PrivateKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	pqCert, err := pqCA.CertBytes()
	if err != nil {
		t.Fatal(err)
	}
	pqKey, err := pqCA.PrivateKeyBytes()
	if err != nil {
		t.Fatal(err)
	}

	tlsConfig, err := ytls.NewTLSAutoConfig(ytls.TlsAutoServerConfig{
		LeafAlgorithm: x509.ECDSA,
		CACert:        rsaCert,
		CAKey:         rsaKey,
		AdditionalCAs: []ytls.TlsAutoCA{{CACert: pqCert, CAKey: pqKey}},
		ServerNames:   []string{"test.example"},
	})
	if err != nil {
		t.Fatal(err)
	}

	lis, err := fixed.NewServer(fixed.ServerConfig{Host: "127.0.0.1:0", Control: fixed.ControlDisableTCP})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := lis.Packet(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(inbound.Hysteria2Protocol{Auth: "secret"}, tlsConfig, lis, &echoHandler{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	host := packet.LocalAddr().String()

	for _, tc := range []struct {
		name string
		ca   []byte
	}{
		{name: "legacy_rsa_ca", ca: rsaCert},
		{name: "mldsa65_ca", ca: pqCert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := testClient(t, host, tc.ca, "")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			target, _ := netapi.ParseAddress("tcp", "example.com:80")
			stream, err := client.Conn(ctx, target)
			if err != nil {
				t.Fatalf("%s client.Conn failed: %v", tc.name, err)
			}
			defer stream.Close()
			_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
			payload := []byte("hello-" + tc.name)
			if _, err := stream.Write(payload); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, len(payload))
			if _, err := io.ReadFull(stream, reply); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(reply, payload) {
				t.Fatalf("unexpected reply %q", reply)
			}
		})
	}
}
