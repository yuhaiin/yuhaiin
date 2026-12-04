package inbound

import (
	"bytes"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
)

func TestFillContractTLSAutoAlgorithmAndMultiCAMigration(t *testing.T) {
	// 1. Fresh tls_auto with explicit ML-DSA-65 algorithm generates ML-DSA-65 primary CA.
	cfg := &contract.TLSAutoTransport{
		ServerNames: []string{"test.example.com"},
		CAAlgorithm: cert.KeyAlgorithmMLDSA65,
	}
	if err := fillContractTLSAuto(cfg); err != nil {
		t.Fatalf("fillContractTLSAuto(mldsa65): %v", err)
	}
	parsed, err := cert.ParseCa(cfg.CACertBase64, cfg.CAKeyBase64)
	if err != nil {
		t.Fatalf("ParseCa: %v", err)
	}
	if got := cert.DetectKeyAlgorithm(parsed.Cert.PublicKey); got != cert.KeyAlgorithmMLDSA65 {
		t.Fatalf("primary CA algorithm = %q, want mldsa65", got)
	}

	// 2. Existing ECDSA primary CA + adding an additional ML-DSA-65 CA keeps both active.
	legacy := &contract.TLSAutoTransport{
		ServerNames: []string{"migrate.example.com"},
	}
	if err := fillContractTLSAuto(legacy); err != nil {
		t.Fatalf("fillContractTLSAuto(legacy): %v", err)
	}
	origCert := bytes.Clone(legacy.CACertBase64)
	origKey := bytes.Clone(legacy.CAKeyBase64)

	legacy.CAs = append(legacy.CAs, contract.TLSAutoCA{Algorithm: cert.KeyAlgorithmMLDSA65})
	if err := fillContractTLSAuto(legacy); err != nil {
		t.Fatalf("fillContractTLSAuto(append mldsa65): %v", err)
	}
	if !bytes.Equal(legacy.CACertBase64, origCert) || !bytes.Equal(legacy.CAKeyBase64, origKey) {
		t.Fatalf("existing primary CA was unexpectedly modified")
	}
	if len(legacy.CAs) != 1 || legacy.CAs[0].ID == "" || len(legacy.CAs[0].CACertBase64) == 0 {
		t.Fatalf("additional CA was not generated properly")
	}
	addedCA, err := cert.ParseCa(legacy.CAs[0].CACertBase64, legacy.CAs[0].CAKeyBase64)
	if err != nil {
		t.Fatalf("ParseCa(additional): %v", err)
	}
	if got := cert.DetectKeyAlgorithm(addedCA.Cert.PublicKey); got != cert.KeyAlgorithmMLDSA65 {
		t.Fatalf("additional CA algorithm = %q, want mldsa65", got)
	}

	// 3. Removing the old primary CA after migration must NOT regenerate a legacy primary CA.
	legacy.CACertBase64 = nil
	legacy.CAKeyBase64 = nil
	if err := fillContractTLSAuto(legacy); err != nil {
		t.Fatalf("fillContractTLSAuto(retire primary): %v", err)
	}
	if len(legacy.CACertBase64) != 0 || len(legacy.CAKeyBase64) != 0 {
		t.Fatalf("retired primary CA should stay empty when additional CAs are present")
	}
}
