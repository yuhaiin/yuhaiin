package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/trie/domain"
	"github.com/Asutorufa/yuhaiin/pkg/register"
)

type Tls struct {
	netapi.Proxy
	tlsConfigPool clientConfigPools
}

func init() {
	register.RegisterProtocol("tls", func(config contractnode.TLS, p netapi.Proxy) (netapi.Proxy, error) {
		return NewClient(tlsConfigFromContract(config), p)
	})
}

func tlsConfigFromContract(config contractnode.TLS) TLSConfig {
	return TLSConfig{
		ServerNames:        config.ServerNames,
		CACert:             config.CACert,
		InsecureSkipVerify: config.InsecureSkipVerify,
		NextProtos:         config.NextProtos,
		ECHConfig:          config.ECHConfig,
	}
}

type clientConfigPools []cliectConfigPool

func (p clientConfigPools) getConfig() *tls.Config {
	if len(p) == 0 {
		return nil
	}
	return p[rand.IntN(len(p))].getConfig()
}

type cliectConfigPool interface {
	getConfig() *tls.Config
}

type fixedConfigPool struct {
	*tls.Config
}

func (f *fixedConfigPool) getConfig() *tls.Config {
	return f.Config
}

type patternServerNameConfigPool struct {
	config           *tls.Config
	serverNameSuffix string
}

func (p *patternServerNameConfigPool) getConfig() *tls.Config {
	c := p.config.Clone()
	c.ServerName = fmt.Sprintf("%s.%s", uuid.New().String(), p.serverNameSuffix)
	return c
}

type bilibiliMcdnPatternServerNameConfigPool struct {
	config           *tls.Config
	serverNameSuffix string
}

func (p *bilibiliMcdnPatternServerNameConfigPool) getConfig() *tls.Config {
	c := p.config.Clone()

	prefix := fmt.Sprintf("xy%dx%dx%dx%dxy", rand.IntN(255), rand.IntN(255), rand.IntN(255), rand.IntN(255))

	if rand.IntN(2) == 0 {
		ipv6 := net.IP{
			byte(rand.IntN(255)), byte(rand.IntN(255)),
			byte(rand.IntN(255)), byte(rand.IntN(255)),
			byte(rand.IntN(255)), byte(rand.IntN(255)),
			byte(rand.IntN(255)), byte(rand.IntN(255)),
			0, 0,
			0, 0,
			0, 0,
			byte(rand.IntN(255)), byte(rand.IntN(255)),
		}.String()

		ipv6 = strings.ReplaceAll(ipv6, ":", "y")

		prefix += ipv6 + "xy"
	}

	c.ServerName = fmt.Sprintf("%s.%s", prefix, p.serverNameSuffix)
	return c
}

func newConfigPool(serverName string, config *tls.Config) cliectConfigPool {
	if len(serverName) <= 2 {
		return &fixedConfigPool{config}
	}

	i := strings.IndexByte(serverName, '.')
	if i > 0 {
		switch serverName[:i] {
		case "<bilibili_mcdn>":
			return &bilibiliMcdnPatternServerNameConfigPool{
				config:           config,
				serverNameSuffix: serverName[i+1:],
			}

		case "*":
			return &patternServerNameConfigPool{
				config:           config,
				serverNameSuffix: serverName[i+1:],
			}
		}
	}

	c := config.Clone()
	c.ServerName = serverName

	return &fixedConfigPool{c}
}

type TLSConfig struct {
	ServerNames        []string `json:"servernames,omitzero"`
	CACert             []byte   `json:"ca_cert,omitzero"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify,omitzero"`
	NextProtos         []string `json:"next_protos,omitzero"`
	ECHConfig          []byte   `json:"ech_config,omitzero"`
}

func NewClient(c TLSConfig, p netapi.Proxy) (netapi.Proxy, error) {
	tls := ParseTLSConfig(c)

	var tlsConfigs []cliectConfigPool
	for _, v := range c.ServerNames {
		tlsConfigs = append(tlsConfigs, newConfigPool(v, tls))
	}

	if len(tlsConfigs) == 0 {
		tlsConfigs = append(tlsConfigs, &fixedConfigPool{tls})
	}

	return &Tls{
		tlsConfigPool: tlsConfigs,
		Proxy:         p,
	}, nil
}

func (t *Tls) Conn(ctx context.Context, addr netapi.Address) (net.Conn, error) {
	c, err := t.Proxy.Conn(ctx, addr)
	if err != nil {
		return nil, err
	}

	tlsConn := tls.Client(c, t.tlsConfigPool.getConfig())

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	return tlsConn, nil
}

func (t *Tls) PacketConn(ctx context.Context, addr netapi.Address) (net.PacketConn, error) {
	return t.Proxy.PacketConn(ctx, addr)
}

func NewServer(c ServerConfig, ii netapi.Listener) (netapi.Listener, error) {
	config, err := ParseServerTLSConfig(c)
	if err != nil {
		return nil, err
	}

	return netapi.NewListener(tls.NewListener(ii, config), ii), nil
}

type ServerCert struct {
	cache      *cert.Cache
	servername string
	algorithm  x509.PublicKeyAlgorithm
}

func (s *ServerCert) Cert() (*tls.Certificate, error) {
	hosts := []string{s.servername}
	if strings.HasPrefix(s.servername, "*.") {
		hosts = append(hosts, s.servername[2:])
	}
	return s.cache.Get(s.algorithm, hosts...)
}

// TlsAutoConfig serves dynamic leaf certificates issued by ca. An explicit leaf
// algorithm applies to classical CAs; an ML-DSA CA issues ML-DSA leaves.
func TlsAutoConfig(ca *cert.Ca, nextProto []string, servername []string, leafAlgorithm ...x509.PublicKeyAlgorithm) *tls.Config {
	algorithm := x509.UnknownPublicKeyAlgorithm
	if len(leafAlgorithm) != 0 && ca.Cert.PublicKeyAlgorithm != x509.MLDSA {
		algorithm = leafAlgorithm[0]
	}
	cache := cert.NewCache(ca, 256)
	store := domain.NewTrie[*ServerCert]()
	for _, v := range servername {
		store.Insert(v, &ServerCert{cache: cache, servername: v, algorithm: algorithm})
	}

	config := &tls.Config{
		NextProtos: nextProto,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi.ServerName == "" {
				return nil, fmt.Errorf("tls server name is empty")
			}

			sc, ok := store.Lookup(chi.ServerName)
			if !ok {
				return nil, fmt.Errorf("tls server name not found")
			}

			return sc.Cert()
		},
	}

	return config
}

type TlsAutoServerConfig struct {
	LeafAlgorithm x509.PublicKeyAlgorithm `json:"-"`
	CACert        []byte                  `json:"ca_cert,omitzero"`
	CAKey         []byte                  `json:"ca_key,omitzero"`
	NextProtos    []string                `json:"next_protos,omitzero"`
	ServerNames   []string                `json:"servernames,omitzero"`
	ECH           TlsAutoECH              `json:"ech,omitzero"`
}

type TlsAutoECH struct {
	Enable     bool   `json:"enable,omitzero"`
	Config     []byte `json:"config,omitzero"`
	PrivateKey []byte `json:"private_key,omitzero"`
}

// NewTLSAutoConfig builds the shared automatic certificate configuration for TCP and QUIC.
func NewTLSAutoConfig(c TlsAutoServerConfig) (*tls.Config, error) {
	if len(c.CACert) == 0 && len(c.CAKey) == 0 {
		return nil, fmt.Errorf("tls_auto has no CA; save the inbound to generate one")
	}
	ca, err := cert.ParseCa(c.CACert, c.CAKey)
	if err != nil {
		return nil, err
	}

	config := TlsAutoConfig(ca, c.NextProtos, c.ServerNames, c.LeafAlgorithm)
	LogPQFallback(config)

	if c.ECH.Enable {
		config.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{
			{
				Config:     ECHConfig(c.ECH.Config),
				PrivateKey: c.ECH.PrivateKey,
			},
		}
	}

	return config, nil
}

func NewTlsAutoServer(c TlsAutoServerConfig, ii netapi.Listener) (netapi.Listener, error) {
	config, err := NewTLSAutoConfig(c)
	if err != nil {
		return nil, err
	}
	return netapi.NewListener(tls.NewListener(ii, config), ii), nil
}

func ParseTLSConfig(t TLSConfig) *tls.Config {
	root, err := x509.SystemCertPool()
	if err != nil {
		log.Error("get x509 system cert pool failed, create new cert pool.", "err", err)
		root = x509.NewCertPool()
	}

	if len(t.CACert) != 0 && !root.AppendCertsFromPEM(t.CACert) {
		log.Error("add cert from pem failed.")
	}

	var servername string
	if len(t.ServerNames) > 0 {
		servername = t.ServerNames[0]
	}

	echConfig := t.ECHConfig
	if len(echConfig) == 0 {
		echConfig = nil
	}

	if echConfig != nil {
		config, err := parseEchConfigListOrConfig(echConfig)
		if err != nil {
			log.Error("parse ech config failed.", "err", err)
		} else {
			echConfig = config
		}
	}

	cfg := &tls.Config{
		ServerName:                     servername,
		RootCAs:                        root,
		NextProtos:                     t.NextProtos,
		InsecureSkipVerify:             t.InsecureSkipVerify,
		ClientSessionCache:             tls.NewLRUClientSessionCache(128),
		EncryptedClientHelloConfigList: echConfig,
	}
	LogPQFallback(cfg)
	return cfg
}

func parseEchConfigListOrConfig(echConfig []byte) ([]byte, error) {
	_, err := ParseECHConfigList(echConfig)
	if err != nil {
		_, err = ECHConfig(echConfig).Spec()
		if err == nil {
			echConfig, err = ECHConfigList([]ECHConfig{ECHConfig(echConfig)})
		}
	}
	if err != nil {
		return nil, err
	}

	return echConfig, nil
}
