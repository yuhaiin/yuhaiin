package inbound

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

func TestSaveKeepsGatewaySecretsWithoutSecretAuthority(t *testing.T) {
	db, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	runtime := NewInbound(netapi.NewErrProxy(errors.New("unused")))
	t.Cleanup(func() { _ = runtime.Close() })
	contracts := NewStore(store.NewInboundStore(db.DB()), runtime)
	link := contract.Inbound{ID: "link", Name: "Link", Network: contract.Network{Type: contract.NetworkEmpty, Empty: &contract.EmptyNetwork{}}, Protocol: contract.Protocol{Type: contract.ProtocolLANLink, LANLink: &contract.LANLinkGateway{Networks: []string{"192.0.2.0/24"}}}}
	writer := secret.WithCapabilities(t.Context(), secret.Capabilities{})
	if err := contracts.Save(writer, link, 0); !errors.Is(err, secret.ErrManage) {
		t.Fatal("a private key was generated without authority", err)
	}
	var recorded []secret.Change
	manager := secret.WithCapabilities(t.Context(), secret.Capabilities{Manage: true, BeforeChange: func(_ context.Context, change secret.Change) error {
		recorded = append(recorded, change)
		return nil
	}})
	if err := contracts.Save(manager, link, 0); err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 1 || !recorded[0].Secrets {
		t.Fatalf("generated key was not recorded once: %+v", recorded)
	}
	stored, err := contracts.Get(t.Context(), "link")
	if err != nil {
		t.Fatal(err)
	}
	client, err := stored.Protocol.LANLink.AddClient(1, "phone")
	if err != nil {
		t.Fatal(err)
	}
	key := stored.Protocol.LANLink.PrivateKey
	if err := contracts.saveLANLinkConfig(t.Context(), stored, true); err != nil {
		t.Fatal(err)
	}

	// An editor opened before the client existed knows neither it nor the key.
	link.Name = "Renamed"
	if err := contracts.Save(writer, link, 0); err != nil {
		t.Fatal("a rename needed secret authority", err)
	}
	stored, err = contracts.Get(t.Context(), "link")
	if err != nil {
		t.Fatal(err)
	}
	gateway := stored.Protocol.LANLink
	if stored.Name != "Renamed" || gateway.PrivateKey != key || len(gateway.Clients) != 1 || gateway.Clients[0].Registration != client.Registration {
		t.Fatalf("rename changed gateway secrets: %+v", stored)
	}

	// Plaintext is not accepted for the rest of the inbound either.
	stored.Transports = []contract.Transport{{Type: contract.TransportReality, Reality: &contract.RealityTransport{PrivateKey: "chosen"}}}
	if err := contracts.Save(writer, stored, 0); !errors.Is(err, secret.ErrManage) {
		t.Fatal("a transport key was set without authority", err)
	}
}
