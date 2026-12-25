package manager

import (
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/certificate"
	"github.com/Asutorufa/yuhaiin/pkg/store/certificates"
)

func TestValidateMaterialAcceptsMLDSA(t *testing.T) {
	ca, err := cert.GenerateCaWithAlgorithm(cert.KeyAlgorithmMLDSA65)
	if err != nil {
		t.Fatalf("GenerateCaWithAlgorithm: %v", err)
	}
	caPEM, err := ca.CertBytes()
	if err != nil {
		t.Fatalf("ca.CertBytes: %v", err)
	}
	leaf, err := ca.GenerateServerCertWithKeyAlgorithm(cert.KeyAlgorithmMLDSA65, "pq.example.com")
	if err != nil {
		t.Fatalf("GenerateServerCertWithKeyAlgorithm: %v", err)
	}
	leafPEM, err := leaf.CertBytes()
	if err != nil {
		t.Fatalf("leaf.CertBytes: %v", err)
	}
	leafKeyPEM, err := leaf.PrivateKeyBytes()
	if err != nil {
		t.Fatalf("leaf.PrivateKeyBytes: %v", err)
	}
	cfg := contract.Config{
		ID:            "00000000-0000-4000-8000-000000000001",
		Name:          "PQ Site",
		Domains:       []string{"pq.example.com"},
		DirectoryURL:  "https://acme.example.com/directory",
		Email:         "ops@example.com",
		TermsAccepted: true,
		Challenge:     contract.Challenge{Type: "http-01", HTTPGatewayID: "00000000-0000-4000-8000-000000000002"},
		TrustPEM:      string(caPEM),
	}
	mat := certificates.Material{
		CertificatePEM: leafPEM,
		PrivateKey:     certificates.NewSecret(leafKeyPEM),
	}
	pair, err := ValidateMaterial(cfg, mat, time.Now())
	if err != nil {
		t.Fatalf("ValidateMaterial rejected ML-DSA cert: %v", err)
	}
	if pair == nil || pair.Leaf == nil {
		t.Fatalf("expected non-nil validated certificate")
	}
}
