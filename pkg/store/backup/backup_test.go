package backup

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"

	"filippo.io/age"
	contractbackup "github.com/Asutorufa/yuhaiin/pkg/contract/backup"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
)

func TestLegacyScheduleIsReportedUntilSettingsAreSaved(t *testing.T) {
	db, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := New(db.DB())
	if legacy, err := store.LegacySchedule(t.Context()); err != nil || legacy {
		t.Fatal(legacy, err)
	}
	if _, err := db.DB().Write().ExecContext(t.Context(), `INSERT INTO backup_settings(id,updated_at,data_json) VALUES(1,1,'{"instanceName":"old","interval":60,"lastBackupHash":"hash","s3":{"enabled":true,"bucket":"backups"}}')`); err != nil {
		t.Fatal(err)
	}
	if legacy, err := store.LegacySchedule(t.Context()); err != nil || !legacy {
		t.Fatal("a removed schedule is not reported", legacy, err)
	}
	option, err := store.Get(t.Context())
	if err != nil || option.S3.Bucket != "backups" {
		t.Fatal("old settings are not readable", option, err)
	}
	if err := store.Save(t.Context(), option); err != nil {
		t.Fatal(err)
	}
	if legacy, err := store.LegacySchedule(t.Context()); err != nil || legacy {
		t.Fatal("saved settings still report the removed schedule", legacy, err)
	}
}

func TestLocalPointRetentionIsOptInBoundedAndCopied(t *testing.T) {
	legacy, err := NormalizeRecoveryPolicy(contractrecovery.Policy{})
	if err != nil || legacy.LocalPoints != nil {
		t.Fatal("legacy point deletion enabled", legacy, err)
	}
	original := &contractrecovery.PointRetention{Enabled: true}
	normalized, err := NormalizeRecoveryPolicy(contractrecovery.Policy{LocalPoints: original})
	if err != nil || normalized.LocalPoints.KeepCount != 3 || normalized.LocalPoints.KeepDays != 30 || original.KeepCount != 0 {
		t.Fatal("local policy was not normalized independently", normalized, err)
	}
	for _, p := range []contractrecovery.PointRetention{{KeepCount: -1}, {KeepCount: 1001}, {KeepDays: -1}, {KeepDays: 3651}} {
		if _, err := NormalizePointRetention(p); err == nil {
			t.Fatal("invalid point retention accepted", p)
		}
	}
}

func TestManagedBackupSettingsPreserveAndProtectSecrets(t *testing.T) {
	db, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := New(db.DB())
	original := contractbackup.Option{S3: contractbackup.S3{Region: "one", AccessKey: "access", SecretKey: "private", EndpointURL: "https://example.test/private?key=proof"}}
	if err := store.Save(t.Context(), original); err != nil {
		t.Fatal(err)
	}
	masked, err := secret.Redact(original)
	if err != nil {
		t.Fatal(err)
	}
	masked.S3.Region = "two"
	ctx := secret.WithCapabilities(t.Context(), secret.Capabilities{})
	if err := store.Save(ctx, masked); err != nil {
		t.Fatal("metadata save failed", err)
	}
	got, err := store.Get(t.Context())
	if err != nil || got.S3.Region != "two" || got.S3.SecretKey != original.S3.SecretKey || got.S3.EndpointURL != original.S3.EndpointURL {
		t.Fatal("metadata save lost backup secrets", err)
	}
	masked, err = secret.Redact(got)
	if err != nil {
		t.Fatal(err)
	}
	masked.S3.SecretKey = "replacement"
	if err := store.Save(ctx, masked); !errors.Is(err, secret.ErrManage) {
		t.Fatal("secret replacement accepted without authority", err)
	}
	got, err = store.Get(t.Context())
	if err != nil || got.S3.SecretKey != original.S3.SecretKey {
		t.Fatal("denied save changed persisted secrets", err)
	}
}

func TestRecoveryPolicyRecipients(t *testing.T) {
	const classical = "age1nahxrjjry7zg4dw6ek3llfxvce25tvyshay306q56zskc42jygeshspnp8"
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	hybrid := identity.Recipient().String()
	for _, tt := range []struct {
		name      string
		recipient string
		ok        bool
	}{
		{"classical", classical, true},
		{"hybrid", hybrid, true},
		{"malformed hybrid", hybrid[:len(hybrid)-1], false},
		{"malformed", "age1pq1", false},
		{"oversized", hybrid + strings.Repeat("q", 4096), false},
	} {
		policy, err := NormalizeRecoveryPolicy(contractrecovery.Policy{Recipient: tt.recipient})
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v", tt.name, err)
		}
		if err == nil && policy.Recipient != tt.recipient {
			t.Errorf("%s: recipient changed", tt.name)
		}
	}
}
