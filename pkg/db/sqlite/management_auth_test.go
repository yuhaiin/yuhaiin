package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestManagementDatabasePrivateSeparateAndIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "management.db")
	db, err := OpenManagement(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), path); err == nil {
		t.Fatal("configuration store accepted a live management database")
	}
	if _, err := db.DB().Write().ExecContext(t.Context(), `INSERT INTO management_users(id,login,role,client_salt,credential,created_at,updated_at) VALUES('admin','admin','admin',randomblob(16),randomblob(32),1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = OpenManagement(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if queryInt(t, db.DB().Write(), `SELECT count(*) FROM management_users`) != 1 {
		t.Fatal("migration replaced identities")
	}
	if queryInt(t, db.DB().Write(), `SELECT count(*) FROM migrate`) != int64(managementDropConfigurationChangesMigration.Version) {
		t.Fatal("migration applied more than once")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Unix mode bits do not describe Windows ACLs; native ACL qualification
	// runs in test-windows.yml.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("private database mode: %v", info.Mode())
	}
	config, err := Open(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer config.Close()
	if _, err := OpenManagement(t.Context(), config.Path()); err == nil {
		t.Fatal("management store accepted a live state database")
	}
	backup, err := ExportConfig(t.Context(), config.DB().Write())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(backup, []byte("management_")) {
		t.Fatal("ordinary configuration export includes management identities")
	}
	if schemaObjectExists(t, config.DB().Write(), "management_users") {
		t.Fatal("authentication table created in state database")
	}
}

func TestManagementSSTPMigrationPreservesExistingCredentialsAndSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "management.db")
	old, err := open(t.Context(), path, "management", func(ctx context.Context, db *sql.DB) error {
		if err := bootstrapBase(ctx, db); err != nil {
			return err
		}
		for _, migration := range []Migration{managementAuthMigration, managementInitializationMigration, proxyCredentialsMigration, managementOAuthMigration, managementAuditMigration} {
			if err := applyMigration(ctx, db, migration); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.DB().Write().ExecContext(t.Context(), `INSERT INTO management_users(id,login,role,client_salt,credential,created_at,updated_at) VALUES('owner','owner','admin',randomblob(16),randomblob(32),1,1);
		INSERT INTO proxy_credentials(id,user_id,name,verifier,wire_verifier,generation,inbounds,protocols,created_at) VALUES('credential','owner','legacy',x'0102',x'0304',1,'[]','["sstp"]',1)`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := OpenManagement(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	var verifier, wire, ntHash []byte
	if err := upgraded.DB().Read().QueryRowContext(t.Context(), `SELECT verifier, wire_verifier, sstp_nt_hash FROM proxy_credentials WHERE id='credential'`).Scan(&verifier, &wire, &ntHash); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(verifier, []byte{1, 2}) || !bytes.Equal(wire, []byte{3, 4}) || ntHash != nil {
		t.Fatal("migration changed existing verifiers or fabricated an SSTP hash")
	}
	if err := upgraded.Close(); err != nil {
		t.Fatal(err)
	}
	if catalog, err := InspectStoreCatalog(t.Context(), path, "management"); err != nil || len(catalog) != managementDropConfigurationChangesMigration.Version || catalog[5].Name != "sstp_proxy_verifiers" || catalog[6].Name != "management_passkeys" {
		t.Fatalf("upgraded management catalog = %v: %v", catalog, err)
	}
	snapshot := filepath.Join(t.TempDir(), "snapshot.db")
	version, err := SnapshotRecoveryDatabase(t.Context(), path, snapshot, "management", 1<<30)
	if err != nil || version != managementDropConfigurationChangesMigration.Version {
		t.Fatalf("snapshot of upgraded management store: version=%d err=%v", version, err)
	}
	reopened, err := OpenManagement(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagementPasskeyMigrationUpgradesVersionSix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "management.db")
	old, err := open(t.Context(), path, "management", func(ctx context.Context, db *sql.DB) error {
		if err := bootstrapBase(ctx, db); err != nil {
			return err
		}
		for _, migration := range []Migration{managementAuthMigration, managementInitializationMigration, proxyCredentialsMigration, managementOAuthMigration, managementAuditMigration, managementSSTPMigration} {
			if err := applyMigration(ctx, db, migration); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.DB().Write().ExecContext(t.Context(), `INSERT INTO management_users(id,login,role,client_salt,credential,created_at,updated_at) VALUES('owner','owner','admin',randomblob(16),x'0102',1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := OpenManagement(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := upgraded.DB().Write().ExecContext(t.Context(), `INSERT INTO management_passkeys(credential_id,user_id,rp_id,data,name,created_at) VALUES(x'1234','owner','example.org',x'010203','key',1)`); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.Close(); err != nil {
		t.Fatal(err)
	}
	if catalog, err := InspectStoreCatalog(t.Context(), path, "management"); err != nil || len(catalog) != managementDropConfigurationChangesMigration.Version || catalog[6].Name != "management_passkeys" {
		t.Fatalf("catalog = %v: %v", catalog, err)
	}
	snapshot := filepath.Join(t.TempDir(), "snapshot.db")
	if version, err := SnapshotRecoveryDatabase(t.Context(), path, snapshot, "management", 1<<30); err != nil || version != managementDropConfigurationChangesMigration.Version {
		t.Fatalf("snapshot version=%d err=%v", version, err)
	}
	reader, err := OpenSnapshotReader(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if queryInt(t, reader, `SELECT count(*) FROM management_passkeys WHERE user_id='owner' AND credential_id=x'1234'`) != 1 {
		t.Fatal("snapshot lost passkey")
	}
}

func TestManagementInitializationMigration(t *testing.T) {
	for _, state := range []string{"empty", "pending", "enrolled", "reset"} {
		t.Run(state, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "management.db")
			old, err := open(t.Context(), path, "management", func(ctx context.Context, db *sql.DB) error {
				if err := bootstrapBase(ctx, db); err != nil {
					return err
				}
				return applyMigration(ctx, db, managementAuthMigration)
			})
			if err != nil {
				t.Fatal(err)
			}
			if state != "empty" {
				var verifier any
				if state == "enrolled" {
					verifier = []byte("old-verifier")
				}
				if _, err := old.DB().Write().ExecContext(t.Context(), `INSERT INTO management_users(id,login,role,client_salt,credential,created_at,updated_at) VALUES('owner','owner','admin',randomblob(16),?,1,1)`, verifier); err != nil {
					t.Fatal(err)
				}
			}
			if state == "reset" {
				if _, err := old.DB().Write().ExecContext(t.Context(), `INSERT INTO management_security_events(occurred_at,event,actor_id,subject_id) VALUES(1,'user.enrolled','owner','owner'),(2,'user.credentials_reset','owner','owner')`); err != nil {
					t.Fatal(err)
				}
			}
			if err := old.Close(); err != nil {
				t.Fatal(err)
			}
			upgraded, err := OpenManagement(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer upgraded.Close()
			var want int64
			if state == "enrolled" || state == "reset" {
				want = 1
			}
			if got := queryInt(t, upgraded.DB().Write(), `SELECT completed FROM management_initialization`); got != want {
				t.Fatalf("completion after upgrade=%d want=%d", got, want)
			}
			// The completion trigger also covers manual CLI enrollment after upgrade.
			if state == "pending" {
				if _, err := upgraded.DB().Write().ExecContext(t.Context(), `UPDATE management_users SET credential=randomblob(32) WHERE id='owner'`); err != nil {
					t.Fatal(err)
				}
				if queryInt(t, upgraded.DB().Write(), `SELECT completed FROM management_initialization`) != 1 {
					t.Fatal("manual enrollment did not close setup")
				}
			}
		})
	}
}

func TestOAuthSessionMigrationPreservesExistingCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "management.db")
	old, err := open(t.Context(), path, "management", func(ctx context.Context, db *sql.DB) error {
		if err := bootstrapBase(ctx, db); err != nil {
			return err
		}
		for _, migration := range []Migration{managementAuthMigration, managementInitializationMigration, proxyCredentialsMigration} {
			if err := applyMigration(ctx, db, migration); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.DB().Write().ExecContext(t.Context(), `INSERT INTO management_users(id,login,role,client_salt,credential,created_at,updated_at) VALUES('owner','owner','admin',randomblob(16),randomblob(32),1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.DB().Write().ExecContext(t.Context(), `INSERT INTO management_credentials(id,user_id,kind,verifier,prefix,scopes,generation,created_at,expires_at) VALUES('old-session','owner','session',x'1234','prefix','null',1,1,9999999999)`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := OpenManagement(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var verifier []byte
	var method, agent, address string
	var seen int64
	if err := db.DB().Read().QueryRowContext(t.Context(), `SELECT verifier,auth_method,user_agent,remote_addr,last_seen FROM management_credentials WHERE id='old-session'`).Scan(&verifier, &method, &agent, &address, &seen); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(verifier, []byte{0x12, 0x34}) || method != "password" || agent != "" || address != "" || seen != 0 {
		t.Fatal("migration changed existing credential or invented device metadata")
	}
}

func TestEnterpriseUpgradePreservesPublishedPasskeysAndSSTPVerifiers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "management.db")
	old, err := open(t.Context(), path, "management", func(ctx context.Context, db *sql.DB) error {
		if err := bootstrapBase(ctx, db); err != nil {
			return err
		}
		for _, migration := range []Migration{managementAuthMigration, managementInitializationMigration, proxyCredentialsMigration, managementOAuthMigration, managementAuditMigration, managementSSTPMigration, managementPasskeyMigration} {
			if err := applyMigration(ctx, db, migration); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.DB().Write().ExecContext(t.Context(), `INSERT INTO management_users(id,login,role,client_salt,credential,created_at,updated_at) VALUES('owner','owner','admin',randomblob(16),x'0102',1,1);
		INSERT INTO proxy_credentials(id,user_id,name,verifier,wire_verifier,sstp_nt_hash,generation,inbounds,protocols,created_at) VALUES('credential','owner','SSTP',x'0102',x'0304',zeroblob(16),1,'[]','["sstp"]',1);
		INSERT INTO management_passkeys(credential_id,user_id,rp_id,data,name,created_at) VALUES(x'1234','owner','example.org',x'010203','key',1)`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		upgraded, err := OpenManagement(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		if queryInt(t, upgraded.DB().Write(), `SELECT count(*) FROM management_passkeys WHERE credential_id=x'1234' AND data=x'010203' AND user_id='owner'`) != 1 || queryInt(t, upgraded.DB().Write(), `SELECT count(*) FROM proxy_credentials WHERE id='credential' AND verifier=x'0102' AND wire_verifier=x'0304' AND sstp_nt_hash=zeroblob(16)`) != 1 {
			t.Fatal("enterprise upgrade or restart lost existing authentication")
		}
		for _, name := range []string{"traffic_groups", "traffic_access_config", "quota_windows", "management_roles"} {
			if !schemaObjectExists(t, upgraded.DB().Write(), name) {
				t.Fatal("missing enterprise table", name)
			}
		}
		if err := upgraded.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestManagementTokenLabelsMigrationKeepsExistingCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "management.db")
	prior, err := knownMigrations("management")
	if err != nil {
		t.Fatal(err)
	}
	prior = prior[:len(prior)-1]
	old, err := open(t.Context(), path, "management", func(ctx context.Context, db *sql.DB) error {
		if err := bootstrapBase(ctx, db); err != nil {
			return err
		}
		for _, migration := range prior {
			if err := applyMigration(ctx, db, migration); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO management_users(id,login,role,client_salt,created_at,updated_at) VALUES('u','legacy','admin',x'00',1,1)`,
		`INSERT INTO management_credentials(id,user_id,kind,verifier,prefix,scopes,generation,created_at) VALUES('c','u','token',x'01','yu_legacy00','[]',1,1)`,
	} {
		if _, err := old.DB().Write().ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := OpenManagement(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var name, note string
	if err := upgraded.DB().Read().QueryRowContext(t.Context(), `SELECT name,note FROM management_credentials WHERE id='c'`).Scan(&name, &note); err != nil || name != "" || note != "" {
		t.Fatalf("legacy token labels = %q/%q, %v", name, note, err)
	}
}
