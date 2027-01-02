package backup

import (
	"path/filepath"
	"strings"
	"testing"

	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	contractsettings "github.com/Asutorufa/yuhaiin/pkg/contract/settings"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/net/trafficcontrol"
	"github.com/Asutorufa/yuhaiin/pkg/paths"
	"github.com/Asutorufa/yuhaiin/pkg/store"
	backupstore "github.com/Asutorufa/yuhaiin/pkg/store/backup"
)

func TestConfigurationExportKeepsPolicyAndActivationState(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sqliteStore, err := storagesqlite.Open(t.Context(), paths.PathGenerator.State(dir))
	if err != nil {
		t.Fatalf("open sqlite failed: %v", err)
	}
	settings := store.NewSettingsStore(sqliteStore.DB())
	if err := backupstore.New(sqliteStore.DB()).RecordRecoveryRuntime(t.Context(), contractrecovery.Runtime{ManagementTLS: "disabled", WorkingDirectory: dir}); err != nil {
		t.Fatal(err)
	}

	if _, err := settings.Save(t.Context(), contractsettings.Settings{NetInterface: "before"}); err != nil {
		t.Fatalf("write initial sqlite config failed: %v", err)
	}
	if _, err := sqliteStore.DB().Write().ExecContext(t.Context(), `INSERT INTO subscriptions(name,updated_at,data_json) VALUES('source',1,'{"name":"source","url":"https://example.org/source-secret","type":"reserve"}')`); err != nil {
		t.Fatal(err)
	}
	shaping := trafficcontrol.Config{Enabled: true, Global: trafficcontrol.Profile{Upload: trafficcontrol.Rate{BytesPerSecond: 2048, BurstBytes: 2048}}}
	if err := store.NewInboundStore(sqliteStore.DB()).SaveTrafficControl(t.Context(), shaping); err != nil {
		t.Fatal(err)
	}
	if _, err := sqliteStore.DB().Write().ExecContext(t.Context(), `INSERT INTO user_usage_settings(id,options_json) VALUES(1,'{"auditDays":30,"maxAuditRows":100000,"hourlyDays":30,"dailyDays":365}'); UPDATE route_configuration_state SET saved_revision=42,applied_revision=41,applied_rules_json='[]',applied_config_json='{}' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	jsonConfiguration, err := storagesqlite.ExportConfig(t.Context(), sqliteStore.DB().Write())
	if err != nil {
		t.Fatal(err)
	}
	jsonTarget, err := storagesqlite.Open(t.Context(), filepath.Join(t.TempDir(), "json-target.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer jsonTarget.Close()
	if err := storagesqlite.RestoreConfig(t.Context(), jsonTarget.DB().Write(), jsonConfiguration); err != nil {
		t.Fatal("configuration JSON could not be restored into a fresh database", err)
	}
	jsonShaping, err := store.NewInboundStore(jsonTarget.DB()).TrafficControl(t.Context())
	if err != nil || !jsonShaping.Enabled || jsonShaping.Global.Upload.BytesPerSecond != 2048 {
		t.Fatal("configuration JSON lost traffic control", jsonShaping, err)
	}
	var jsonSavedRevision, jsonAppliedRevision int
	if err := jsonTarget.DB().Read().QueryRowContext(t.Context(), `SELECT saved_revision,applied_revision FROM route_configuration_state WHERE id=1`).Scan(&jsonSavedRevision, &jsonAppliedRevision); err != nil || jsonSavedRevision != 42 || jsonAppliedRevision != 41 {
		t.Fatal("configuration JSON lost route activation state", jsonSavedRevision, jsonAppliedRevision, err)
	}
	var jsonUsage string
	if err := jsonTarget.DB().Read().QueryRowContext(t.Context(), `SELECT options_json FROM user_usage_settings WHERE id=1`).Scan(&jsonUsage); err != nil || !strings.Contains(jsonUsage, `"maxAuditRows":100000`) {
		t.Fatal("configuration JSON lost usage settings", jsonUsage, err)
	}
}
