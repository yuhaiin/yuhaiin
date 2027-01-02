package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func openBefore(t *testing.T, kind, path, name string) *Store {
	t.Helper()
	known, err := knownMigrations(kind)
	if err != nil {
		t.Fatal(err)
	}
	end := slices.IndexFunc(known, func(m Migration) bool { return m.Name == name })
	old, err := open(t.Context(), path, kind, func(ctx context.Context, db *sql.DB) error {
		if err := bootstrapBase(ctx, db); err != nil {
			return err
		}
		for _, migration := range known[:end] {
			if err := applyMigration(ctx, db, migration); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return old
}

func exec(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, statement := range statements {
		if _, err := db.ExecContext(t.Context(), statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

const insertOldChange = `INSERT INTO configuration_changes VALUES('change','kind','id','committed','direct','u','u',1,1,0,'1','','{"clientSecret":"plaintext-history-proof"}','null','null')`

func fileContains(t *testing.T, path, text string) bool {
	t.Helper()
	for _, name := range []string{path, path + "-wal"} {
		data, err := os.ReadFile(name)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(text)) {
			return true
		}
	}
	return false
}

func TestConfigurationHistoryIsErasedFromDatabaseFiles(t *testing.T) {
	for _, test := range []struct {
		kind, migration string
		reopen          func(context.Context, string) (*Store, error)
	}{
		{"management", managementDropConfigurationChangesMigration.Name, OpenManagement},
		{"configuration", dropConfigurationChangesMigration.Name, Open},
	} {
		t.Run(test.kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			old := openBefore(t, test.kind, path, test.migration)
			if test.kind == "management" {
				exec(t, old.DB().Write(), `INSERT INTO management_users(id,login,role,client_salt,created_at,updated_at) VALUES('u','user','admin',x'00',1,1)`)
			}
			exec(t, old.DB().Write(), insertOldChange)
			if err := old.Close(); err != nil {
				t.Fatal(err)
			}
			if !fileContains(t, path, "plaintext-history-proof") {
				t.Fatal("fixture does not contain the old history")
			}
			for range 2 {
				upgraded, err := test.reopen(t.Context(), path)
				if err != nil {
					t.Fatal(err)
				}
				latest, err := SupportedSchemaVersion(test.kind)
				if err != nil {
					t.Fatal(err)
				}
				db := upgraded.DB().Write()
				if schemaObjectExists(t, db, "configuration_changes") || queryInt(t, db, `SELECT count(*) FROM migrate`) != int64(latest) {
					t.Fatal("migration missing or repeated")
				}
				if queryInt(t, db, `SELECT count(*) FROM metadata WHERE key='scrub_pending'`) != 0 {
					t.Fatal("scrub did not finish")
				}
				if fileContains(t, path, "plaintext-history-proof") {
					t.Fatal("old secret is still in the database file")
				}
				if test.kind == "management" && !schemaObjectExists(t, db, "management_oauth_revisions") {
					t.Fatal("provider revision clock was removed")
				}
				if err := upgraded.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestInterruptedHistoryScrubResumesOnNextOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	old := openBefore(t, "configuration", path, dropConfigurationChangesMigration.Name)
	exec(t, old.DB().Write(), insertOldChange)
	// The process stops after the migration commits and before the file rewrite.
	if err := applyMigration(t.Context(), old.DB().Write(), dropConfigurationChangesMigration); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if !fileContains(t, path, "plaintext-history-proof") {
		t.Fatal("DROP TABLE alone erased the data; this test no longer covers the scrub")
	}
	upgraded, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	if fileContains(t, path, "plaintext-history-proof") {
		t.Fatal("interrupted scrub was not resumed")
	}
}

func TestRemovedConfigurationPermissionsLeaveRolesAndScopesUsable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "management.db")
	old := openBefore(t, "management", path, managementDropConfigurationChangesMigration.Name)
	exec(t, old.DB().Write(),
		`INSERT INTO management_users(id,login,role,client_salt,created_at,updated_at) VALUES('u','user','admin',x'00',1,1)`,
		`INSERT INTO management_roles(id,name,description,permissions,revision) VALUES('mixed','Mixed','','["configuration:read","nodes:read","configuration:rollback","routes:read"]',3),('only','Only','','["configuration:write"]',1),('other','Other','','["nodes:read"]',1)`,
		`INSERT INTO management_credentials(id,user_id,kind,verifier,prefix,scopes,generation,created_at,expires_at) VALUES('mixed','u','token',x'01','a','["configuration:read","nodes:read"]',0,1,0),('only','u','token',x'02','b','["configuration:read"]',0,1,0)`)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := OpenManagement(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	for query, want := range map[string]string{
		`SELECT permissions FROM management_roles WHERE id='mixed'`:  `["nodes:read","routes:read"]`,
		`SELECT permissions FROM management_roles WHERE id='only'`:   `[]`,
		`SELECT permissions FROM management_roles WHERE id='other'`:  `["nodes:read"]`,
		`SELECT scopes FROM management_credentials WHERE id='mixed'`: `["nodes:read"]`,
		`SELECT scopes FROM management_credentials WHERE id='only'`:  `["configuration:read"]`,
	} {
		if got := queryString(t, upgraded.DB().Write(), query); got != want {
			t.Errorf("%s = %s, want %s", query, got, want)
		}
	}
}
