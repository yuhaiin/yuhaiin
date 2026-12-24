package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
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
	register.RegisterContractPoint("tls", func(config contractnode.TLS, p netapi.Proxy) (netapi.Proxy, error) {
		return NewClient(tlsConfigFromContract(config), p)
	})
}

func tlsConfigFromContract(config contractnode.TLS) TLSConfig {
	return TLSConfig{
		Enable:             config.Enable,
		ServerNames:        config.ServerNames,
		CACert:             config.CACert,
		InsecureSkipVerify: config.InsecureSkipVerify,
		NextProtos:         config.NextProtos,
		ECHConfig:          config.ECHConfig,
		PQMode:             config.PQMode,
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
	Enable             bool     `json:"enable"`
	ServerNames        []string `json:"servernames,omitzero"`
	CACert             [][]byte `json:"ca_cert,omitzero"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify,omitzero"`
	NextProtos         []string `json:"next_protos,omitzero"`
	ECHConfig          []byte   `json:"ech_config,omitzero"`
	PQMode             string   `json:"pq_mode,omitzero"`
}

func NewClient(c TLSConfig, p netapi.Proxy) (netapi.Proxy, error) {
	if _, err := NormalizePQMode(c.PQMode); err != nil {
		return nil, err
	}
	tls := ParseTLSConfig(c)
	if tls == nil {
		return p, nil
	}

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

type autoCAEntry struct {
	ca         *cert.Ca
	cache      *cert.Cache
	keyAlgo    string
	leafAlgo   string
	isPQ       bool
	sigSchemes []tls.SignatureScheme
}

func newAutoCAEntry(ca *cert.Ca, leafAlgorithm x509.PublicKeyAlgorithm) *autoCAEntry {
	caAlgo := cert.DetectKeyAlgorithm(ca.Cert.PublicKey)
	leafAlgo := caAlgo
	// Respect an explicit classical leaf override (e.g. ECDSA for Hysteria2) only
	// for classical CAs; ML-DSA CAs always issue matching ML-DSA leaves.
	if !strings.HasPrefix(caAlgo, "mldsa") && leafAlgorithm != x509.UnknownPublicKeyAlgorithm {
		switch leafAlgorithm {
		case x509.ECDSA:
			leafAlgo = cert.KeyAlgorithmECDSA
		case x509.Ed25519:
			leafAlgo = cert.KeyAlgorithmEd25519
		case x509.RSA:
			leafAlgo = cert.KeyAlgorithmRSA
		}
	}
	return &autoCAEntry{
		ca:         ca,
		cache:      cert.NewCache(ca, 256),
		keyAlgo:    caAlgo,
		leafAlgo:   leafAlgo,
		isPQ:       strings.HasPrefix(leafAlgo, "mldsa"),
		sigSchemes: signatureSchemesForKeyAlgo(leafAlgo),
	}
}

func signatureSchemesForKeyAlgo(algo string) []tls.SignatureScheme {
	switch algo {
	case cert.KeyAlgorithmMLDSA44:
		return []tls.SignatureScheme{tls.MLDSA44}
	case cert.KeyAlgorithmMLDSA65:
		return []tls.SignatureScheme{tls.MLDSA65}
	case cert.KeyAlgorithmMLDSA87:
		return []tls.SignatureScheme{tls.MLDSA87}
	case cert.KeyAlgorithmEd25519:
		return []tls.SignatureScheme{tls.Ed25519}
	case cert.KeyAlgorithmECDSA:
		return []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512}
	case cert.KeyAlgorithmRSA:
		return []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512, tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512}
	default:
		return nil
	}
}

func (e *autoCAEntry) matchesClient(schemes []tls.SignatureScheme) bool {
	if len(schemes) == 0 || len(e.sigSchemes) == 0 {
		return true
	}
	for _, s := range e.sigSchemes {
		if slices.Contains(schemes, s) {
			return true
		}
	}
	return false
}

type ServerCert struct {
	cache      *cert.Cache
	ca         *cert.Ca
	entries    []*autoCAEntry
	servername string
	algorithm  x509.PublicKeyAlgorithm
	mu         sync.Mutex
}

func (s *ServerCert) Cert() (*tls.Certificate, error) {
	return s.CertForClient(nil)
}

func (s *ServerCert) CertForClient(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	hosts := []string{s.servername}
	if strings.HasPrefix(s.servername, "*.") {
		hosts = append(hosts, s.servername[2:])
	}
	if len(s.entries) > 0 {
		selected := s.selectEntry(chi)
		return selected.cache.GetForKeyAlgorithm(selected.leafAlgo, hosts...)
	}
	s.mu.Lock()
	if s.cache == nil {
		s.cache = cert.NewCache(s.ca, 256)
	}
	cache := s.cache
	s.mu.Unlock()
	algorithm := s.algorithm
	if algorithm == x509.UnknownPublicKeyAlgorithm {
		algorithm = s.ca.Cert.PublicKeyAlgorithm
	}
	return cache.Get(algorithm, hosts...)
}

func (s *ServerCert) selectEntry(chi *tls.ClientHelloInfo) *autoCAEntry {
	if len(s.entries) == 1 || chi == nil || len(chi.SignatureSchemes) == 0 {
		return s.entries[0]
	}
	// Prefer a post-quantum ML-DSA CA when the client advertises support for it.
	for _, entry := range s.entries {
		if entry.isPQ && entry.matchesClient(chi.SignatureSchemes) {
			return entry
		}
	}
	// Otherwise fall back to the first classical CA supported by the client.
	for _, entry := range s.entries {
		if !entry.isPQ && entry.matchesClient(chi.SignatureSchemes) {
			return entry
		}
	}
	return s.entries[0]
}

func TlsAutoConfig(ca *cert.Ca, nextProto []string, servername []string, leafAlgorithm ...x509.PublicKeyAlgorithm) *tls.Config {
	return TlsAutoConfigMulti([]*cert.Ca{ca}, nextProto, servername, leafAlgorithm...)
}

// TlsAutoConfigMulti serves dynamic leaf certificates from one or more active
// CAs simultaneously (e.g. a classical CA alongside an ML-DSA CA during migration),
// selecting the best CA for each client's advertised TLS signature schemes.
func TlsAutoConfigMulti(cas []*cert.Ca, nextProto []string, servername []string, leafAlgorithm ...x509.PublicKeyAlgorithm) *tls.Config {
	var algorithm x509.PublicKeyAlgorithm
	if len(leafAlgorithm) != 0 {
		algorithm = leafAlgorithm[0]
	}
	entries := make([]*autoCAEntry, 0, len(cas))
	for _, ca := range cas {
		if ca == nil {
			continue
		}
		entries = append(entries, newAutoCAEntry(ca, algorithm))
	}
	store := domain.NewTrie[*ServerCert]()
	for _, v := range servername {
		sc := &ServerCert{
			entries:    entries,
			servername: v,
			algorithm:  algorithm,
		}
		if len(entries) > 0 {
			sc.ca = entries[0].ca
			sc.cache = entries[0].cache
		}
		store.Insert(v, sc)
	}

	config := &tls.Config{
		NextProtos: nextProto,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi.ServerName == "" {
				return nil, fmt.Errorf("tls server name is empty")
			}

			sc, ok := store.SearchString(chi.ServerName)
			if !ok {
				return nil, fmt.Errorf("tls server name not found")
			}

			return sc.CertForClient(chi)
		},
	}

	return config
}

type TlsAutoCA struct {
	CACert []byte `json:"ca_cert,omitzero"`
	CAKey  []byte `json:"ca_key,omitzero"`
}

type TlsAutoServerConfig struct {
	LeafAlgorithm x509.PublicKeyAlgorithm `json:"-"`
	CACert        []byte                  `json:"ca_cert,omitzero"`
	CAKey         []byte                  `json:"ca_key,omitzero"`
	AdditionalCAs []TlsAutoCA             `json:"additional_cas,omitzero"`
	NextProtos    []string                `json:"next_protos,omitzero"`
	ServerNames   []string                `json:"servernames,omitzero"`
	PQMode        string                  `json:"pq_mode,omitzero"`
	ECH           TlsAutoECH              `json:"ech,omitzero"`
}

type TlsAutoECH struct {
	Enable     bool   `json:"enable,omitzero"`
	Config     []byte `json:"config,omitzero"`
	PrivateKey []byte `json:"private_key,omitzero"`
}

// NewTLSAutoConfig builds the shared automatic certificate configuration for TCP and QUIC.
func NewTLSAutoConfig(c TlsAutoServerConfig) (*tls.Config, error) {
	if _, err := NormalizePQMode(c.PQMode); err != nil {
		return nil, err
	}
	var cas []*cert.Ca
	if len(c.CACert) != 0 || len(c.CAKey) != 0 {
		ca, err := cert.ParseCa(c.CACert, c.CAKey)
		if err != nil {
			return nil, err
		}
		cas = append(cas, ca)
	}
	for i, extra := range c.AdditionalCAs {
		if len(extra.CACert) == 0 && len(extra.CAKey) == 0 {
			continue
		}
		ca, err := cert.ParseCa(extra.CACert, extra.CAKey)
		if err != nil {
			return nil, fmt.Errorf("parse additional ca[%d]: %w", i, err)
		}
		cas = append(cas, ca)
	}
	if len(cas) == 0 {
		return nil, fmt.Errorf("tls_auto requires at least one CA certificate and private key")
	}

	config := TlsAutoConfigMulti(cas, c.NextProtos, c.ServerNames, c.LeafAlgorithm)
	ApplyPQPolicy(config, c.PQMode)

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
	if !t.Enable {
		return nil
	}

	root, err := x509.SystemCertPool()
	if err != nil {
		log.Error("get x509 system cert pool failed, create new cert pool.", "err", err)
		root = x509.NewCertPool()
	}

	for i := range t.CACert {
		ok := root.AppendCertsFromPEM(t.CACert[i])
		if !ok {
			log.Error("add cert from pem failed.")
		}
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
	ApplyPQPolicy(cfg, t.PQMode)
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
