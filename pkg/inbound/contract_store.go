package inbound

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"
	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/reality"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"github.com/Asutorufa/yuhaiin/pkg/net/trafficcontrol"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
	plainstore "github.com/Asutorufa/yuhaiin/pkg/store"
	"github.com/Asutorufa/yuhaiin/pkg/sysnet"
)

type ContractStore struct {
	store    *plainstore.InboundStore
	runtime  *Inbound
	migrator LegacyTunMigrator
	configMu sync.Mutex
	qosMu    sync.Mutex // Serializes durable writes with runtime snapshot activation.
}

func NewContractStore(store *plainstore.InboundStore, runtime *Inbound) *ContractStore {
	return &ContractStore{store: store, runtime: runtime}
}

// LegacyTunMigrator converts TUN route settings into System Network rules
// and returns the inbounds whose legacy settings can be cleared.
type LegacyTunMigrator interface {
	MigrateLegacyTun(ctx context.Context, inbounds []contract.Inbound, readFile func(string) ([]byte, error)) ([]string, error)
}

// SetLegacyTunMigration migrates legacy TUN routing at Sync and on every
// save, including inbounds restored from older backups.
func (s *ContractStore) SetLegacyTunMigration(m LegacyTunMigrator) { s.migrator = m }

// migrateLegacyTun converts legacy TUN routing and clears it from storage.
// On failure the inbounds keep their legacy fields (which TUNs ignore) and
// migration is retried next time.
func (s *ContractStore) migrateLegacyTun(ctx context.Context, items []contract.Inbound) []contract.Inbound {
	if s.migrator == nil || !slices.ContainsFunc(items, sysnet.HasLegacyRouting) {
		return items
	}
	cleared, err := s.migrator.MigrateLegacyTun(ctx, items, os.ReadFile)
	if err != nil {
		log.Error("migrate TUN routing to System Network failed", "err", err)
		return items
	}
	for i, item := range items {
		if !slices.Contains(cleared, item.ID) {
			continue
		}
		next := sysnet.ClearLegacyRouting(item)
		if err := s.store.Save(secret.WithResolvedConfiguration(ctx), next, time.Now().Unix()); err != nil {
			log.Error("clear migrated TUN routing failed", "inbound", item.ID, "err", err)
			continue
		}
		items[i] = next
	}
	return items
}

func (s *ContractStore) Sync(ctx context.Context) error {
	// Listeners must never admit a stream with the default unlimited policy
	// while durable configuration is still being loaded or validated.
	s.qosMu.Lock()
	defer s.qosMu.Unlock()
	qos, err := s.store.TrafficControl(ctx)
	if err != nil {
		return err
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	if err := s.runtime.SetTrafficControl(qos); err != nil {
		return err
	}
	s.applySettings(settings)
	items, err := s.List(ctx)
	if err != nil {
		return err
	}
	items = s.migrateLegacyTun(ctx, items)
	var result error
	for _, item := range items {
		if err := item.Validate(); err != nil {
			s.runtime.mu.Lock()
			s.runtime.recordState(item.ID, "failed", err.Error())
			s.runtime.mu.Unlock()
			log.Warn("skip invalid stored inbound runtime", "id", item.ID, "err", err)
			continue
		}
		result = errors.Join(result, s.runtime.SaveContract(item))
	}
	return result
}

// TrafficControl provides the persisted QoS profiles used by both the API
// and the engine. Runtime activation occurs after durable validation/save.
func (s *ContractStore) TrafficControlStatus() trafficcontrol.Status {
	return s.runtime.TrafficControlStatus()
}

func (s *ContractStore) TrafficControl(ctx context.Context) (trafficcontrol.Config, error) {
	return s.store.TrafficControl(ctx)
}
func (s *ContractStore) SaveTrafficControl(ctx context.Context, cfg trafficcontrol.Config) error {
	s.qosMu.Lock()
	defer s.qosMu.Unlock()
	if err := s.store.SaveTrafficControl(ctx, cfg); err != nil {
		return err
	}
	return s.runtime.SetTrafficControl(cfg)
}

func (s *ContractStore) List(ctx context.Context) ([]contract.Inbound, error) {
	return s.store.List(ctx)
}

func (s *ContractStore) Get(ctx context.Context, id string) (contract.Inbound, error) {
	return s.store.Get(ctx, id)
}

func (s *ContractStore) Save(ctx context.Context, inbound contract.Inbound, updatedAt int64) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	previous, err := s.store.Get(ctx, inbound.ID)
	if err != nil && !errors.Is(err, plainstore.ErrNotFound) {
		return err
	}
	if inbound.Protocol.LANLink != nil {
		// Clients and generated values belong to the gateway. An editor opened
		// earlier must not restore revoked clients or replace secrets.
		next := *inbound.Protocol.LANLink
		next.Clients, next.Subnet, next.PrivateKey = nil, "", ""
		if existing := previous.Protocol.LANLink; existing != nil {
			next.Clients, next.Subnet, next.PrivateKey = existing.Clients, existing.Subnet, existing.PrivateKey
			ctx = secret.WithResolvedConfiguration(ctx)
		}
		inbound.Protocol.LANLink = &next
	}
	inbound, err = secret.Merge(ctx, inbound, previous)
	if err != nil {
		return err
	}
	if err := fillGeneratedContractFields(&inbound); err != nil {
		return err
	}
	if updatedAt == 0 {
		updatedAt = time.Now().Unix()
	}
	if err := s.store.Save(secret.WithResolvedConfiguration(ctx), inbound, updatedAt); err != nil {
		return err
	}
	saved, err := s.store.Get(ctx, inbound.ID)
	if err != nil {
		return err
	}
	saved = s.migrateLegacyTun(ctx, []contract.Inbound{saved})[0]
	return s.runtime.SaveContract(saved)
}

func (s *ContractStore) Delete(ctx context.Context, id string) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	// Serialize the SQLite delete with the periodic ingress flush. Otherwise
	// a stale snapshot could recreate statistics after the inbound is removed.
	s.runtime.mu.Lock()
	defer s.runtime.mu.Unlock()
	if err := s.store.Delete(ctx, id); err != nil {
		return err
	}
	err := s.runtime.removeLocked(id)
	delete(s.runtime.countersByID, id)
	delete(s.runtime.statisticsLastSaved, id)
	return err
}

func (s *ContractStore) Settings(ctx context.Context) (plainstore.InboundSettings, error) {
	return s.store.Settings(ctx)
}

func (s *ContractStore) SaveSettings(ctx context.Context, settings plainstore.InboundSettings) error {
	if err := s.store.SaveSettings(ctx, settings); err != nil {
		return err
	}
	s.applySettings(settings)
	return nil
}

func (s *ContractStore) applySettings(settings plainstore.InboundSettings) {
	s.runtime.SetHijackDns(settings.HijackDNS)
	s.runtime.SetHijackDnsFakeip(settings.HijackDNSFakeIP)
	s.runtime.SetSniff(settings.Sniff)
}

func fillGeneratedContractFields(inbound *contract.Inbound) error {
	if inbound.Protocol.LANLink != nil {
		return inbound.Protocol.LANLink.FillDefaults()
	}
	if inbound.Protocol.Type == contract.ProtocolSSH && inbound.Protocol.SSH != nil {
		if err := fillContractSSHHostKey(inbound.Protocol.SSH); err != nil {
			return err
		}
	}
	for i := range inbound.Transports {
		transport := &inbound.Transports[i]
		switch transport.Type {
		case contract.TransportTLSAuto:
			if transport.TLSAuto == nil {
				continue
			}
			if err := fillContractTLSAuto(transport.TLSAuto); err != nil {
				return err
			}
		case contract.TransportReality:
			if transport.Reality == nil {
				continue
			}
			if err := fillContractReality(transport.Reality); err != nil {
				return err
			}
		}
	}
	return nil
}

// fillContractReality generates the keys of a new inbound. A saved inbound keeps
// its keys: adding an ML-DSA-65 seed to it is left to the operator.
func fillContractReality(config *contract.RealityTransport) error {
	if config.PrivateKey == "" {
		pri, pub, err := reality.GenerateKey()
		if err != nil {
			return err
		}
		config.PrivateKey = pri
		config.PublicKey = pub
		if config.MLDSA65Seed == "" {
			config.MLDSA65Seed = reality.GenerateMLDSA65Seed()
		}
	}
	verify, err := reality.MLDSA65Verify(config.MLDSA65Seed)
	if err != nil {
		return err
	}
	config.MLDSA65Verify = verify
	return nil
}

func fillContractTLSAuto(config *contract.TLSAutoTransport) error {
	if _, err := tls.NormalizePQMode(config.PQMode); err != nil {
		return err
	}
	if config.ECH != nil && config.ECH.Enabled {
		if config.ECH.OuterSNI == "" {
			config.ECH.OuterSNI = rand.Text()
		}
		if len(config.ECH.ConfigBase64) == 0 || len(config.ECH.PrivateKeyBase64) == 0 {
			var id [1]byte
			_, _ = rand.Read(id[:])
			privateBytes, echConfig, err := tls.NewECHConfigWithKEM(id[0], []byte(config.ECH.OuterSNI), config.ECH.PQ)
			if err != nil {
				return err
			}
			config.ECH.ConfigBase64 = echConfig
			config.ECH.PrivateKeyBase64 = privateBytes
		}
	}

	hasPrimary := len(config.CACertBase64) != 0 || len(config.CAKeyBase64) != 0
	if hasPrimary {
		parsed, err := cert.ParseCa(config.CACertBase64, config.CAKeyBase64)
		if err != nil {
			return fmt.Errorf("parse ca failed: %w", err)
		}
		if config.CAAlgorithm == "" {
			config.CAAlgorithm = cert.DetectKeyAlgorithm(parsed.Cert.PublicKey)
		}
	}

	for i := range config.CAs {
		entry := &config.CAs[i]
		if entry.ID == "" {
			entry.ID = uuid.New().String()
		}
		if len(entry.CACertBase64) != 0 || len(entry.CAKeyBase64) != 0 {
			parsed, err := cert.ParseCa(entry.CACertBase64, entry.CAKeyBase64)
			if err != nil {
				return fmt.Errorf("parse additional ca[%d] failed: %w", i, err)
			}
			if entry.Algorithm == "" {
				entry.Algorithm = cert.DetectKeyAlgorithm(parsed.Cert.PublicKey)
			}
			continue
		}
		algo, err := cert.NormalizeKeyAlgorithm(entry.Algorithm)
		if err != nil {
			return fmt.Errorf("additional ca[%d]: %w", i, err)
		}
		if algo == "" {
			algo = cert.KeyAlgorithmECDSA
		}
		log.Info("tls additional ca cert or key is empty, generating new ca", "algorithm", algo)
		ca, err := cert.GenerateCaWithAlgorithm(algo)
		if err != nil {
			return err
		}
		certBytes, err := ca.CertBytes()
		if err != nil {
			return err
		}
		keyBytes, err := ca.PrivateKeyBytes()
		if err != nil {
			return err
		}
		entry.Algorithm = algo
		entry.CACertBase64 = certBytes
		entry.CAKeyBase64 = keyBytes
	}

	if hasPrimary || len(config.CAs) > 0 {
		return nil
	}

	algo, err := cert.NormalizeKeyAlgorithm(config.CAAlgorithm)
	if err != nil {
		return err
	}
	if algo == "" {
		algo = cert.KeyAlgorithmECDSA
	}
	log.Info("tls ca cert or key is empty, regenerate new ca", "algorithm", algo)

	ca, err := cert.GenerateCaWithAlgorithm(algo)
	if err != nil {
		return err
	}
	certBytes, err := ca.CertBytes()
	if err != nil {
		return err
	}
	keyBytes, err := ca.PrivateKeyBytes()
	if err != nil {
		return err
	}

	config.CAAlgorithm = algo
	config.CACertBase64 = certBytes
	config.CAKeyBase64 = keyBytes
	return nil
}

// fillContractSSHHostKey creates the server identity once before persisting
// the inbound. Secret merging preserves an existing key on subsequent saves.
func fillContractSSHHostKey(config *contract.SSHProtocol) error {
	if config.HostKey != "" {
		return nil
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate SSH host key: %w", err)
	}
	bytes, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return fmt.Errorf("encode SSH host key: %w", err)
	}
	config.HostKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: bytes}))
	return nil
}
