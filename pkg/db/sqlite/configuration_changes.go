package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Asutorufa/yuhaiin/pkg/log"
)

// The staged configuration workflow is gone. Its original DDL stays here,
// unchanged, because released databases record these migrations.
var configurationChangesSchema = []string{
	`CREATE TABLE configuration_changes(id TEXT PRIMARY KEY,kind TEXT NOT NULL,resource_id TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('staged','committed')),origin TEXT NOT NULL,created_by TEXT NOT NULL,committed_by TEXT NOT NULL,created_at INTEGER NOT NULL,committed_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,revision TEXT NOT NULL,rollback_of TEXT NOT NULL,before_json TEXT NOT NULL,after_json TEXT NOT NULL,diff_json TEXT NOT NULL)`,
	`CREATE INDEX configuration_changes_recent ON configuration_changes(state,created_at DESC,id DESC)`,
	`CREATE INDEX configuration_changes_resource ON configuration_changes(kind,resource_id,created_at DESC)`,
}

var configurationChangesMigration = Migration{Version: 25, Name: "configuration_changes", Statements: configurationChangesSchema}
var managementConfigurationChangesMigration = Migration{Version: 14, Name: "management_configuration_changes", Statements: append([]string{
	// Provider revisions cannot repeat after deletion/recreation: an in-flight
	// verified flow from an earlier configuration must never regain validity.
	`CREATE TABLE management_oauth_revisions(provider TEXT PRIMARY KEY,revision INTEGER NOT NULL CHECK(revision>0))`,
	`INSERT INTO management_oauth_revisions(provider,revision) SELECT provider,revision FROM management_oauth_providers`,
}, configurationChangesSchema...)}

// The dropped journal held plaintext secrets, and DROP TABLE only moves its
// pages to the free list. The metadata key survives until scrubDroppedSecrets
// has rewritten the file, so an interrupted upgrade scrubs on the next open.
var dropConfigurationChangesMigration = Migration{Version: 29, Name: "drop_configuration_changes", Statements: []string{
	`INSERT OR REPLACE INTO metadata(key,value) SELECT 'scrub_pending','1' WHERE EXISTS(SELECT 1 FROM configuration_changes)`,
	`DROP TABLE configuration_changes`,
}}

var managementDropConfigurationChangesMigration = Migration{Version: 18, Name: "management_drop_configuration_changes", Statements: []string{
	`INSERT OR REPLACE INTO metadata(key,value) SELECT 'scrub_pending','1' WHERE EXISTS(SELECT 1 FROM management_users)`,
	`DROP TABLE configuration_changes`,
	// The workflow's permissions no longer exist, and a custom role naming an
	// unknown permission is rejected for every user who holds it. A scope list
	// which would become empty stays as it is and grants nothing.
	`UPDATE management_roles SET permissions=` + withoutConfigurationPermissions("permissions") + ` WHERE permissions LIKE '%"configuration:%'`,
	removeConfigurationScopes("management_credentials"),
	removeConfigurationScopes("management_oauth_clients"),
	removeConfigurationScopes("management_oauth_grants"),
	removeConfigurationScopes("management_oauth_codes"),
}}

func withoutConfigurationPermissions(column string) string {
	return `(SELECT json_group_array(value) FROM json_each(` + column + `) WHERE value NOT IN ('configuration:read','configuration:write','configuration:rollback'))`
}

func removeConfigurationScopes(table string) string {
	remaining := withoutConfigurationPermissions("scopes")
	return `UPDATE ` + table + ` SET scopes=` + remaining + ` WHERE scopes LIKE '%"configuration:%' AND ` + remaining + `<>'[]'`
}

// scrubDroppedSecrets rewrites the database once after a migration removed
// plaintext secrets. A failure, such as a full disk, must not stop startup; the
// next open tries again.
func scrubDroppedSecrets(ctx context.Context, db *sql.DB) error {
	var pending string
	err := db.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key='scrub_pending'`).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read sqlite scrub state: %w", err)
	}
	if err := Compact(ctx, db); err != nil {
		log.Warn("removing old configuration history from the database file failed; it will be retried", "err", err)
		return ctx.Err()
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM metadata WHERE key='scrub_pending'`); err != nil {
		return fmt.Errorf("finish sqlite scrub: %w", err)
	}
	return nil
}
