package tls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/register"
)

func init() {
	register.RegisterTransport(contractinbound.TransportTLS, func(c contractinbound.TLSTransport, lis netapi.Listener) (netapi.Listener, error) {
		if c.TLS == nil {
			return nil, errors.New("tls transport missing tls config")
		}
		return NewServer(InboundServerConfig(*c.TLS), lis)
	})
	register.RegisterTransport(contractinbound.TransportTLSAuto, NewTlsAutoServer)
}

// InboundServerConfig converts the inbound contract, which names the same
// settings differently from the outbound one.
func InboundServerConfig(c contractinbound.ServerTLSConfig) ServerConfig {
	out := ServerConfig{NextProtos: c.NextProtos}
	for _, cert := range c.Certificates {
		out.Certificates = append(out.Certificates, inboundCertificate(cert))
	}
	if len(c.ServerNameCertificate) > 0 {
		out.ServerNameCertificate = make(map[string]CertificateConfig, len(c.ServerNameCertificate))
		for name, cert := range c.ServerNameCertificate {
			out.ServerNameCertificate[name] = inboundCertificate(cert)
		}
	}
	return out
}

func inboundCertificate(c contractinbound.Certificate) CertificateConfig {
	return CertificateConfig{Cert: c.CertBase64, Key: c.KeyBase64, CertFilePath: c.CertFile, KeyFilePath: c.KeyFile}
}

// QUICServerConfig returns the TLS settings of a protocol that owns its QUIC
// handshake. The single TLS transport configures the handshake rather than
// wrapping a listener.
func QUICServerConfig(protocol string, transports []contractinbound.Transport, allowAuto bool) (*tls.Config, error) {
	var config *tls.Config
	for _, transport := range transports {
		if transport.Type == contractinbound.TransportNormal {
			continue
		}
		if config != nil {
			return nil, fmt.Errorf("%s requires exactly one TLS transport", protocol)
		}
		var err error
		switch {
		case transport.Type == contractinbound.TransportTLS:
			if transport.TLS == nil || transport.TLS.TLS == nil {
				return nil, fmt.Errorf("%s TLS transport has no certificate", protocol)
			}
			config, err = ParseServerTLSConfig(InboundServerConfig(*transport.TLS.TLS))
		case transport.Type == contractinbound.TransportTLSAuto && allowAuto:
			if len(transport.TLSAuto.ServerNames) == 0 {
				return nil, fmt.Errorf("%s TLS-auto requires serverNames", protocol)
			}
			auto := *transport.TLSAuto
			auto.NextProtos = nil // the protocol sets its own
			config, err = NewTLSAutoConfig(auto, x509.ECDSA)
		default:
			return nil, fmt.Errorf("%s does not support transport %q", protocol, transport.Type)
		}
		if err != nil {
			return nil, err
		}
	}
	if config == nil {
		return nil, fmt.Errorf("%s requires a TLS transport", protocol)
	}
	return config, nil
}
