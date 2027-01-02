package hysteria2

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"testing"
	"time"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	"github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/fixed"
	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
)

func TestTLSAutoCAAlgorithms(t *testing.T) {
	for _, algorithm := range []string{cert.KeyAlgorithmRSA, cert.KeyAlgorithmMLDSA65} {
		t.Run(algorithm, func(t *testing.T) {
			ca, err := cert.GenerateCaWithAlgorithm(algorithm)
			if err != nil {
				t.Fatal(err)
			}
			caPEM, err := ca.CertBytes()
			if err != nil {
				t.Fatal(err)
			}
			caKey, err := ca.PrivateKeyBytes()
			if err != nil {
				t.Fatal(err)
			}
			tlsConfig, err := ytls.NewTLSAutoConfig(contractinbound.TLSAutoTransport{
				CACertBase64: caPEM,
				CAKeyBase64:  caKey,
				ServerNames:  []string{"test.example"},
			}, x509.ECDSA)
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

			client := testClient(t, packet.LocalAddr().String(), caPEM, "")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			target, _ := netapi.ParseAddress("tcp", "example.com:80")
			stream, err := client.Conn(ctx, target)
			if err != nil {
				t.Fatalf("client.Conn failed: %v", err)
			}
			defer stream.Close()
			_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
			payload := []byte("hello-" + algorithm)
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
