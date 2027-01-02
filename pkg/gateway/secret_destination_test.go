package gateway

import (
	"context"
	"errors"
	"testing"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

func credentialedGateway(backend string, headers map[string][]string) contract.Config {
	return contract.Config{Gateways: []contract.Gateway{{
		ID:           "g",
		Policies:     []contract.Rule{{ID: "r", Action: contract.Action{Type: "reverse_proxy", Upstream: "u", Rewrite: contract.Rewrite{Headers: headers}}}},
		BackendPools: []contract.Upstream{{ID: "u", Backends: []contract.Backend{{URL: backend}}}, {ID: "other", Backends: []contract.Backend{{URL: "https://other.example"}}}},
	}}}
}

func TestUpstreamDestinationIsBoundToRewriteCredentials(t *testing.T) {
	headers := map[string][]string{"Authorization": {"Bearer hunter2"}}
	old := credentialedGateway("https://real.example", headers)
	moved := credentialedGateway("https://attacker.example", headers)
	unmanaged := secret.WithCapabilities(t.Context(), secret.Capabilities{})
	if err := authorizeUpstreamDestinations(unmanaged, old, moved); !errors.Is(err, secret.ErrManage) {
		t.Fatal("rewrite credential was redirected through its upstream", err)
	}
	trust := credentialedGateway("https://real.example", headers)
	trust.Gateways[0].BackendPools[0].TrustPEM = "attacker CA"
	if err := authorizeUpstreamDestinations(unmanaged, old, trust); !errors.Is(err, secret.ErrManage) {
		t.Fatal("rewrite credential lost its upstream trust anchor", err)
	}
	fallback := func(config contract.Config) contract.Config {
		g := config.Gateways[0]
		g.Fallback, g.Policies = g.Policies[0].Action, nil
		return contract.Config{Gateways: []contract.Gateway{g}}
	}
	if err := authorizeUpstreamDestinations(unmanaged, fallback(old), fallback(moved)); !errors.Is(err, secret.ErrManage) {
		t.Fatal("gateway default action was not covered", err)
	}
	var audited secret.Change
	managed := secret.WithCapabilities(t.Context(), secret.Capabilities{Manage: true, BeforeChange: func(_ context.Context, c secret.Change) error { audited = c; return nil }})
	if err := authorizeUpstreamDestinations(managed, old, moved); err != nil || !audited.Secrets {
		t.Fatal(err, audited)
	}
}

func TestUpstreamChangesWithoutExposureNeedNoManage(t *testing.T) {
	unmanaged := secret.WithCapabilities(t.Context(), secret.Capabilities{})
	headers := map[string][]string{"Authorization": {"Bearer hunter2"}}
	old := credentialedGateway("https://real.example", headers)
	unrelated := credentialedGateway("https://real.example", headers)
	unrelated.Gateways[0].BackendPools[1].Backends[0].URL = "https://moved.example"
	if err := authorizeUpstreamDestinations(unmanaged, old, unrelated); err != nil {
		t.Fatal("an upstream without credentials was protected", err)
	}
	limits := credentialedGateway("https://real.example", headers)
	limits.Gateways[0].BackendPools[0].MaxConnections = 8
	if err := authorizeUpstreamDestinations(unmanaged, old, limits); err != nil {
		t.Fatal("an unrelated upstream setting was protected", err)
	}
	if err := authorizeUpstreamDestinations(unmanaged, credentialedGateway("https://real.example", nil), credentialedGateway("https://moved.example", nil)); err != nil {
		t.Fatal("a rule without credentials was protected", err)
	}
}

func TestWorkspaceSaveKeepsSecretsInOnePass(t *testing.T) {
	current := contract.Config{Version: contract.Version, Gateways: []contract.Gateway{{ID: "web", Name: "Web", Fallback: contract.Action{Type: "block", Rewrite: contract.Rewrite{Headers: map[string][]string{"Authorization": {"Bearer hunter2"}}}}}}}
	store := &memoryStore{config: current}
	manager, err := NewManager(t.Context(), store, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	masked, err := secret.Redact(manager.Config())
	if err != nil {
		t.Fatal(err)
	}
	masked.Gateways[0].Name = "Renamed"
	writer := secret.WithCapabilities(t.Context(), secret.Capabilities{})
	saved, err := manager.Save(writer, masked)
	if err != nil {
		t.Fatal("a rename needed secret authority", err)
	}
	if got := saved.Gateways[0]; got.Name != "Renamed" || got.Fallback.Rewrite.Headers["Authorization"][0] != "Bearer hunter2" {
		t.Fatalf("rename lost the credential: %+v", got)
	}
	if _, err := manager.Save(writer, masked); err == nil {
		t.Fatal("a stale workspace was saved")
	}
}
