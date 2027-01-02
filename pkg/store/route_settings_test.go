package store

import (
	"path/filepath"
	"testing"

	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
)

func TestRouteSettingsStoreSettings(t *testing.T) {
	ctx := t.Context()
	sqliteStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqliteStore.Close() }()

	store := NewRouteSettingsStore(sqliteStore.DB())
	input := contractroute.Config{
		DirectResolver:       "direct",
		ProxyResolver:        "proxy",
		ResolveLocally:       true,
		UdpProxyFqdnStrategy: "resolve",
	}
	if err := store.SaveSettings(ctx, input); err != nil {
		t.Fatal(err)
	}
	got, err := store.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	input.Revision = 1
	input.DefaultMode = "proxy"
	input.DefaultTarget.Type = "default"
	if got != input {
		t.Fatalf("settings = %+v, want %+v", got, input)
	}
}

func TestRouteSettingsStoreListSettings(t *testing.T) {
	ctx := t.Context()
	sqliteStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqliteStore.Close() }()

	store := NewRouteSettingsStore(sqliteStore.DB())
	input := contractroute.ListConfig{
		RefreshInterval: 3600,
		LastRefreshTime: 123,
		Error:           "last error",
		HostIndexDisk:   true,
		MaxMindDBGeoIP:  contractroute.MaxMindDBGeoIP{DownloadURL: "https://example.com/geo.mmdb", Error: "geo error"},
	}
	if err := store.SaveListSettings(ctx, input); err != nil {
		t.Fatal(err)
	}
	got, err := store.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != input {
		t.Fatalf("list settings = %+v, want %+v", got, input)
	}
}

func TestRouteSettingsStoreListSettingsDefaultsHostIndexDisk(t *testing.T) {
	ctx := t.Context()
	sqliteStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqliteStore.Close() }()

	store := NewRouteSettingsStore(sqliteStore.DB())
	got, err := store.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.HostIndexDisk {
		t.Fatalf("default host index storage = false, want true")
	}

	if _, err := sqliteStore.DB().Write().ExecContext(ctx, `
		INSERT INTO settings_kv(section, key, value_json, updated_at)
		VALUES ('route_extra', 'refresh_config', '{"refresh_interval":0}', 1)
	`); err != nil {
		t.Fatal(err)
	}
	got, err = store.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.HostIndexDisk {
		t.Fatalf("host index storage for old config = false, want true")
	}

	if err := store.SaveListSettings(ctx, contractroute.ListConfig{HostIndexDisk: false}); err != nil {
		t.Fatal(err)
	}
	got, err = store.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.HostIndexDisk {
		t.Fatalf("explicitly disabled host index storage = true, want false")
	}
}
