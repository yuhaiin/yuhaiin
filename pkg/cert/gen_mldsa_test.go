package cert

import (
	"crypto/x509"
	"testing"
)

func TestGenerateCaWithAlgorithmRoundTrip(t *testing.T) {
	algos := []string{
		KeyAlgorithmECDSA,
		KeyAlgorithmEd25519,
		KeyAlgorithmRSA,
		KeyAlgorithmMLDSA44,
		KeyAlgorithmMLDSA65,
		KeyAlgorithmMLDSA87,
	}
	for _, algo := range algos {
		t.Run(algo, func(t *testing.T) {
			ca, err := GenerateCaWithAlgorithm(algo)
			if err != nil {
				t.Fatalf("GenerateCaWithAlgorithm(%s): %v", algo, err)
			}
			if got := DetectKeyAlgorithm(ca.Cert.PublicKey); got != algo {
				t.Fatalf("DetectKeyAlgorithm = %q, want %q", got, algo)
			}
			certPEM, err := ca.CertBytes()
			if err != nil {
				t.Fatalf("CertBytes: %v", err)
			}
			keyPEM, err := ca.PrivateKeyBytes()
			if err != nil {
				t.Fatalf("PrivateKeyBytes: %v", err)
			}
			parsed, err := ParseCa(certPEM, keyPEM)
			if err != nil {
				t.Fatalf("ParseCa: %v", err)
			}
			cache := NewCache(parsed, 8)
			leaf, err := cache.GetForKeyAlgorithm(algo, "pq.example.com")
			if err != nil {
				t.Fatalf("Cache.GetForKeyAlgorithm: %v", err)
			}
			if got := DetectKeyAlgorithm(leaf.Leaf.PublicKey); got != algo {
				t.Fatalf("leaf DetectKeyAlgorithm = %q, want %q", got, algo)
			}
			roots := x509.NewCertPool()
			roots.AddCert(parsed.Cert)
			if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
				DNSName: "pq.example.com",
				Roots:   roots,
			}); err != nil {
				t.Fatalf("leaf verify failed: %v", err)
			}
		})
	}
}
