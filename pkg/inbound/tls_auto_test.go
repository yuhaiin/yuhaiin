package inbound

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
)

func TestFillTLSAutoCA(t *testing.T) {
	var config contract.TLSAutoTransport
	if err := fillTLSAuto(&config); err != nil {
		t.Fatal(err)
	}
	ca, err := cert.ParseCa(config.CACertBase64, config.CAKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	if got := cert.DetectKeyAlgorithm(ca.Cert.PublicKey); got != cert.KeyAlgorithmECDSA {
		t.Fatalf("generated a %s CA", got)
	}

	for _, algorithm := range []string{cert.KeyAlgorithmRSA, cert.KeyAlgorithmECDSA, cert.KeyAlgorithmMLDSA65} {
		ca, err := cert.GenerateCaWithAlgorithm(algorithm)
		if err != nil {
			t.Fatal(err)
		}
		certPEM, _ := ca.CertBytes()
		keyPEM, _ := ca.PrivateKeyBytes()
		config := contract.TLSAutoTransport{CACertBase64: certPEM, CAKeyBase64: keyPEM}
		if err := fillTLSAuto(&config); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(config.CACertBase64, certPEM) || !bytes.Equal(config.CAKeyBase64, keyPEM) {
			t.Errorf("replaced the saved %s CA", algorithm)
		}
	}
}

// Members of earlier versions are ignored, and the primary CA is kept.
func TestTLSAutoReadsEarlierConfigurations(t *testing.T) {
	ca, err := cert.GenerateCa()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _ := ca.CertBytes()
	keyPEM, _ := ca.PrivateKeyBytes()
	primary := `"caCertBase64":"` + base64.StdEncoding.EncodeToString(certPEM) + `","caKeyBase64":"` + base64.StdEncoding.EncodeToString(keyPEM) + `",`
	for name, member := range map[string]string{"primary CA": primary, "only additional CAs": ""} {
		t.Run(name, func(t *testing.T) {
			var config contract.TLSAutoTransport
			if err := json.Unmarshal([]byte(`{"serverNames":["a.example"],`+member+`"caAlgorithm":"mldsa65","pqMode":"require",
				"cas":[{"id":"x","algorithm":"mldsa65","caCertBase64":"AAE=","caKeyBase64":"AAE="}],
				"ech":{"enabled":true,"outerSni":"b.example","pq":true}}`), &config); err != nil {
				t.Fatal(err)
			}
			if err := fillTLSAuto(&config); err != nil {
				t.Fatal(err)
			}
			if _, err := cert.ParseCa(config.CACertBase64, config.CAKeyBase64); err != nil {
				t.Fatal(err)
			}
			if member != "" && !bytes.Equal(config.CACertBase64, certPEM) {
				t.Fatal("replaced the primary CA")
			}
			data, err := json.Marshal(config)
			if err != nil || strings.Contains(string(data), `"cas"`) || strings.Contains(string(data), `"pq"`) || !config.ECH.Enabled || len(config.ECH.ConfigBase64) == 0 {
				t.Fatalf("saved %s, %v", data, err)
			}
		})
	}
}
