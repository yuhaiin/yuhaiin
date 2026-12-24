package masque

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"github.com/Asutorufa/yuhaiin/pkg/contract/transport"
	"math/big"
	"net"
	"net/netip"
	"time"

	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	ytls "github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/wireguard"
	"github.com/Asutorufa/yuhaiin/pkg/register"
	"github.com/apernet/quic-go/http3"
)

const (
	ApiUrl      = "https://api.cloudflareclient.com"
	ApiVersion  = "v0a4471"
	ConnectSNI  = "consumer-masque.cloudflareclient.com"
	ConnectSNI2 = "masque.cloudflareclient.com"
	// unused for now
	ZeroTierSNI   = "zt-masque.cloudflareclient.com"
	ConnectURI    = "https://cloudflareaccess.com"
	DefaultModel  = "PC"
	KeyTypeWg     = "curve25519"
	TunTypeWg     = "wireguard"
	KeyTypeMasque = "secp256r1"
	TunTypeMasque = "masque"
	DefaultLocale = "en_US"
)

var Headers = map[string]string{
	"User-Agent":        "WARP for Android",
	"CF-Client-Version": "a-6.35-4471",
	"Content-Type":      "application/json; charset=UTF-8",
	"Connection":        "Keep-Alive",
}

func PrepareTlsConfig(privKey *ecdsa.PrivateKey, peerPubKey *ecdsa.PublicKey, cert [][]byte, sni string) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: cert,
				PrivateKey:  privKey,
			},
		},
		ServerName: sni,
		NextProtos: []string{http3.NextProtoH3},
		// WARN: SNI is usually not for the endpoint, so we must skip verification
		InsecureSkipVerify: true,
		// we pin to the endpoint public key
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("MASQUE server returned no certificate")
			}

			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}

			if _, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok {
				// we only support ECDSA
				// TODO: don't hardcode cert type in the future
				// as backend can start using different cert types
				return x509.ErrUnsupportedAlgorithm
			}

			if !cert.PublicKey.(*ecdsa.PublicKey).Equal(peerPubKey) {
				// reason is incorrect, but the best I could figure
				// detail explains the actual reason

				//10 is NoValidChains, but we support go1.22 where it's not defined
				return x509.CertificateInvalidError{Cert: cert, Reason: 10, Detail: "remote endpoint has a different public key than what we trust in config.json"}
			}

			return nil
		},
	}

	return tlsConfig, nil
}

func GenerateCert(privKey *ecdsa.PrivateKey, pubKey *ecdsa.PublicKey) ([][]byte, error) {
	cert, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(1 * 24 * time.Hour),
	}, &x509.Certificate{}, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, err
	}

	return [][]byte{cert}, nil
}

func init() {
	register.RegisterContractPoint("cloudflare_warp_masque", func(config contractnode.CloudflareWarpMasque, p netapi.Proxy) (netapi.Proxy, error) {
		return NewCloudflareWarpMasque(Config{
			TCPSettings:       config.TCPSettings,
			PrivateKey:        config.PrivateKey,
			Endpoint:          config.Endpoint,
			EndpointPublicKey: config.EndpointPublicKey,
			LocalAddresses:    config.LocalAddresses,
			MTU:               config.MTU,
			Transport:         config.Transport,
			PQMode:            config.PQMode,
		}, p)
	})
}

type Config struct {
	TCPSettings       *transport.TCPSettings `json:"tcpSettings,omitzero"`
	PrivateKey        string                 `json:"private_key"`
	Endpoint          string                 `json:"endpoint"`
	EndpointPublicKey string                 `json:"endpoint_public_key"`
	LocalAddresses    []string               `json:"local_addresses,omitzero"`
	MTU               int32                  `json:"mtu,omitzero"`
	Transport         string                 `json:"transport,omitzero"`
	PQMode            string                 `json:"pq_mode,omitzero"`
}

func NewCloudflareWarpMasque(o Config, p netapi.Proxy) (netapi.Proxy, error) {
	localAddresses, err := wireguard.ParseEndpoints(o.LocalAddresses)
	if err != nil {
		return nil, err
	}

	udpAddr, err := netip.ParseAddrPort(o.Endpoint)
	if err != nil {
		addr, er := netip.ParseAddr(o.Endpoint)
		if er != nil {
			return nil, fmt.Errorf("failed to parse endpoint: %v", err)
		}

		udpAddr = netip.AddrPortFrom(addr, 443)
	}

	privKeyB64, err := base64.StdEncoding.DecodeString(o.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private key: %v", err)
	}

	privKey, err := x509.ParseECPrivateKey(privKeyB64)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %v", err)
	}

	endpointPubKeyB64, _ := pem.Decode([]byte(o.EndpointPublicKey))
	if endpointPubKeyB64 == nil {
		return nil, fmt.Errorf("failed to decode endpoint public key")
	}

	pubKey, err := x509.ParsePKIXPublicKey(endpointPubKeyB64.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %v", err)
	}

	ecPubKey, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("failed to assert public key as ECDSA")
	}

	cert, err := GenerateCert(privKey, ecPubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to generate cert: %v", err)
	}

	tlsConfig, err := PrepareTlsConfig(privKey, ecPubKey, cert, ConnectSNI2)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare tls config: %v", err)
	}
	if _, err := ytls.NormalizePQMode(o.PQMode); err != nil {
		return nil, fmt.Errorf("masque: %w", err)
	}
	ytls.ApplyPQPolicy(tlsConfig, o.PQMode)

	if o.MTU == 0 {
		o.MTU = 1280
	}

	return NewMasqueWithTransport(p, tlsConfig, net.UDPAddrFromAddrPort(udpAddr), localAddresses, int(o.MTU), o.Transport, o.TCPSettings)
}
