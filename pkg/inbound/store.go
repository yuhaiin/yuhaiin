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

	"github.com/Asutorufa/yuhaiin/pkg/cert"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/reality"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tls"
	"github.com/Asutorufa/yuhaiin/pkg/net/trafficcontrol"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
	"github.com/Asutorufa/yuhaiin/pkg/store"
	"github.com/Asutorufa/yuhaiin/pkg/sysnet"
)

type Store struct {
	store    *store.InboundStore
	runtime  *Inbound
	migrator LegacyTunMigrator
	configMu sync.Mutex
	qosMu    sync.Mutex // Serializes durable writes with runtime snapshot activation.
}

func NewStore(store *store.InboundStore, runtime *Inbound) *Store {
	return &Store{store: store, runtime: runtime}
}

// LegacyTunMigrator converts TUN route settings into System Network rules
// and returns the inbounds whose legacy settings can be cleared.
type LegacyTunMigrator interface {
	MigrateLegacyTun(ctx context.Context, inbounds []contract.Inbound, readFile func(string) ([]byte, error)) ([]string, error)
}

// SetLegacyTunMigration migrates legacy TUN routing at Sync and on every
// save, including inbounds restored from older backups.
func (s *Store) SetLegacyTunMigration(m LegacyTunMigrator) { s.migrator = m }

// migrateLegacyTun converts legacy TUN routing and clears it from storage.
// On failure the inbounds keep their legacy fields (which TUNs ignore) and
// migration is retried next time.
func (s *Store) migrateLegacyTun(ctx context.Context, items []contract.Inbound) []contract.Inbound {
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
		next, err := s.store.Update(ctx, item.ID, 0, func(previous contract.Inbound) (contract.Inbound, error) {
			return sysnet.ClearLegacyRouting(previous), nil
		})
		if err != nil {
			log.Error("clear migrated TUN routing failed", "inbound", item.ID, "err", err)
			continue
		}
		items[i] = next
	}
	return items
}

func (s *Store) Sync(ctx context.Context) error {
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
		result = errors.Join(result, s.runtime.Save(item))
	}
	return result
}

// TrafficControl provides the persisted QoS profiles used by both the API
// and the engine. Runtime activation occurs after durable validation/save.
func (s *Store) TrafficControlStatus() trafficcontrol.Status {
	return s.runtime.TrafficControlStatus()
}

func (s *Store) TrafficControl(ctx context.Context) (trafficcontrol.Config, error) {
	return s.store.TrafficControl(ctx)
}
func (s *Store) SaveTrafficControl(ctx context.Context, cfg trafficcontrol.Config) error {
	s.qosMu.Lock()
	defer s.qosMu.Unlock()
	if err := s.store.SaveTrafficControl(ctx, cfg); err != nil {
		return err
	}
	return s.runtime.SetTrafficControl(cfg)
}

func (s *Store) List(ctx context.Context) ([]contract.Inbound, error) {
	return s.store.List(ctx)
}

func (s *Store) Get(ctx context.Context, id string) (contract.Inbound, error) {
	return s.store.Get(ctx, id)
}

func (s *Store) Save(ctx context.Context, inbound contract.Inbound, updatedAt int64) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	saved, err := s.store.Update(ctx, inbound.ID, updatedAt, func(previous contract.Inbound) (contract.Inbound, error) {
		next := inbound
		if inbound.Protocol.LANLink != nil {
			// Clients and generated values belong to the gateway. An editor opened
			// earlier must not restore revoked clients or replace secrets.
			link := *inbound.Protocol.LANLink
			link.Clients, link.Subnet, link.PrivateKey = nil, "", ""
			if previous.Protocol.LANLink != nil {
				kept, err := secret.Retain(ctx, previous)
				if err != nil {
					return next, err
				}
				existing := kept.Protocol.LANLink
				link.Clients, link.Subnet, link.PrivateKey = existing.Clients, existing.Subnet, existing.PrivateKey
			}
			next.Protocol.LANLink = &link
		}
		next, err := secret.Merge(ctx, next, previous)
		if err != nil {
			return next, err
		}
		generated, err := fillGeneratedFields(&next)
		if err != nil || !generated {
			return next, err
		}
		return next, secret.AuthorizeChange(ctx, "inbound:"+next.ID)
	})
	if err != nil {
		return err
	}
	saved = s.migrateLegacyTun(ctx, []contract.Inbound{saved})[0]
	return s.runtime.Save(saved)
}

func (s *Store) Delete(ctx context.Context, id string) error {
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

func (s *Store) Settings(ctx context.Context) (store.InboundSettings, error) {
	return s.store.Settings(ctx)
}

func (s *Store) SaveSettings(ctx context.Context, settings store.InboundSettings) error {
	if err := s.store.SaveSettings(ctx, settings); err != nil {
		return err
	}
	s.applySettings(settings)
	return nil
}

func (s *Store) applySettings(settings store.InboundSettings) {
	s.runtime.SetHijackDns(settings.HijackDNS)
	s.runtime.SetHijackDnsFakeip(settings.HijackDNSFakeIP)
	s.runtime.SetSniff(settings.Sniff)
}

// fillGeneratedFields completes what the gateway derives or generates itself. It
// reports whether it created a secret.
func fillGeneratedFields(inbound *contract.Inbound) (generated bool, err error) {
	if link := inbound.Protocol.LANLink; link != nil {
		generated = link.PrivateKey == ""
		return generated, link.FillDefaults()
	}
	if inbound.Protocol.Type == contract.ProtocolSSH && inbound.Protocol.SSH != nil {
		generated = inbound.Protocol.SSH.HostKey == ""
		if err := fillSSHHostKey(inbound.Protocol.SSH); err != nil {
			return false, err
		}
	}
	for i := range inbound.Transports {
		transport := &inbound.Transports[i]
		switch {
		case transport.Type == contract.TransportTLSAuto && transport.TLSAuto != nil:
			// The fields are read before the call that may fill them.
			ech := transport.TLSAuto.ECH
			if len(transport.TLSAuto.CAKeyBase64) == 0 || ech != nil && ech.Enabled && len(ech.PrivateKeyBase64) == 0 {
				generated = true
			}
			if err := fillTLSAuto(transport.TLSAuto); err != nil {
				return false, err
			}
		case transport.Type == contract.TransportReality && transport.Reality != nil:
			generated = generated || transport.Reality.PrivateKey == ""
			if err := fillReality(transport.Reality); err != nil {
				return false, err
			}
		}
	}
	return generated, nil
}

// fillReality generates the keys of a new inbound. A saved inbound keeps its
// keys: adding an ML-DSA-65 seed to it is left to the operator.
func fillReality(config *contract.RealityTransport) error {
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

func fillTLSAuto(config *contract.TLSAutoTransport) error {
	if config.ECH != nil && config.ECH.Enabled {
		if config.ECH.OuterSNI == "" {
			config.ECH.OuterSNI = rand.Text()
		}
		if len(config.ECH.ConfigBase64) == 0 || len(config.ECH.PrivateKeyBase64) == 0 {
			var id [1]byte
			_, _ = rand.Read(id[:])
			private, echConfig, err := tls.NewECHConfig(id[0], []byte(config.ECH.OuterSNI))
			if err != nil {
				return err
			}
			config.ECH.ConfigBase64 = echConfig
			config.ECH.PrivateKeyBase64 = private.Bytes()
		}
	}

	if len(config.CACertBase64) != 0 || len(config.CAKeyBase64) != 0 {
		if _, err := cert.ParseCa(config.CACertBase64, config.CAKeyBase64); err != nil {
			return fmt.Errorf("parse ca failed: %w", err)
		}
		return nil
	}

	log.Info("tls ca cert and key are empty, generate new ca")
	ca, err := cert.GenerateCa()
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

	config.CACertBase64 = certBytes
	config.CAKeyBase64 = keyBytes
	return nil
}

// fillSSHHostKey creates the server identity once before persisting
// the inbound. Secret merging preserves an existing key on subsequent saves.
func fillSSHHostKey(config *contract.SSHProtocol) error {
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
