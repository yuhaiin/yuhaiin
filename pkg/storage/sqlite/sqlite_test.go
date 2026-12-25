package sqlite

import (
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestOpenBootstrapsEmptyDatabase(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state.db")

	store, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open sqlite store failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("state.db was not created: %v", err)
	}

	if got := queryInt(t, store.DB().Write(), `PRAGMA foreign_keys`); got != 1 {
		t.Fatalf("foreign_keys pragma = %d, want 1", got)
	}
	if got := queryString(t, store.DB().Write(), `PRAGMA locking_mode`); got != sqliteExpectedLockingMode {
		t.Fatalf("locking_mode pragma = %q, want %q", got, sqliteExpectedLockingMode)
	}
	if got := queryInt(t, store.DB().Write(), `PRAGMA synchronous`); got != sqliteExpectedSynchronous {
		t.Fatalf("synchronous pragma = %d, want %d", got, sqliteExpectedSynchronous)
	}
	if got := queryInt(t, store.DB().Write(), `PRAGMA busy_timeout`); got != sqliteExpectedBusyTimeout {
		t.Fatalf("busy_timeout pragma = %d, want %d", got, sqliteExpectedBusyTimeout)
	}

	for _, name := range []string{
		"metadata",
		"migrate",
		"android_extra_preferences",
		"settings_kv",
		"dns_settings",
		"dns_resolvers",
		"inbound_settings",
		"inbounds",
		"nodes",
		"nodes_fts",
		"node_tags",
		"subscriptions",
		"share_feeds",
		"share_feed_access",
		"route_settings",
		"route_rules",
		"route_lists",
		"route_list_refresh",
		"backup_settings",
		"statistics_kv",
		"traffic_hourly",
		"connection_sessions",
		"connection_history",
		"failed_connection_history",
		"fakeip_entries",
		"fakeip_cursors",
		"fakeip_pool_counts",
		"settings_json",
		"inbounds_v2",
		"nodes_v2",
		"resolvers_v2",
		"route_rules_v2",
		"route_lists_v2",
		"route_registries",
		"telemetry_dimension_values",
		"traffic_dimension_daily",
		"failure_dimension_daily",
		"gateway_statistics",
		"inbound_statistics",
		"node_runtime_stats",
		"user_usage_totals",
		"user_usage_buckets",
		"user_usage_audit",
		"dns_query_history",
		"dns_query_history_settings",
	} {
		if !schemaObjectExists(t, store.DB().Write(), name) {
			t.Fatalf("schema object %q was not created", name)
		}
	}

	if got := queryString(t, store.DB().Write(), `SELECT value FROM metadata WHERE key = 'schema_version'`); got != "28" {
		t.Fatalf("metadata schema_version = %q, want 28", got)
	}

	if got := queryInt(t, store.DB().Write(), `SELECT COUNT(*) FROM migrate`); got != int64(len(migrations)) {
		t.Fatalf("migrate row count = %d, want %d", got, len(migrations))
	}
}

func TestTelemetryMigrationNormalizesSourceValues(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := sql.Open(driverName, path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := configure(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := bootstrapBase(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, migration := range migrations[:5] {
		if err := applyMigration(ctx, db, migration); err != nil {
			t.Fatal(err)
		}
	}
	bucket := time.Now().UTC().Truncate(time.Hour).Unix()
	for _, value := range []string{
		"http2.h-20-2127.0.0.1:52001",
		"http2.h-21-2example.com:443",
		"http2.h-22-2[2407:cdc0::1]:52002",
	} {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO traffic_dimension_hourly(bucket_start_utc, dimension, value, download_bytes, updated_at)
			VALUES (?, 'source', ?, 1, ?)
		`, bucket, value, bucket); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.DB().Read().QueryContext(ctx, `
		SELECT v.value
		FROM traffic_dimension_hourly h
		JOIN telemetry_dimension_values v ON v.id = h.value_id
		WHERE v.dimension = 'source'
		ORDER BY v.value
	`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		got = append(got, value)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"127.0.0.1", "2407:cdc0::1", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized source values = %v, want %v", got, want)
	}
}

func TestOpenIsIdempotent(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state.db")

	first, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("first open failed: %v", err)
	}
	_ = first.Close()

	second, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("second open failed: %v", err)
	}
	defer func() { _ = second.Close() }()

	if got := queryInt(t, second.DB().Write(), `SELECT COUNT(*) FROM migrate WHERE version = 1`); got != 1 {
		t.Fatalf("migration version 1 count = %d, want 1", got)
	}
}

func TestOpenSharesDatabasePerPath(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state.db")

	first, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("first open failed: %v", err)
	}
	second, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("second open failed: %v", err)
	}

	if first.DB() != second.DB() {
		t.Fatal("expected opens for the same path to share one *sqldb.DB")
	}

	key, err := canonicalPath(path)
	if err != nil {
		t.Fatalf("canonical path failed: %v", err)
	}

	sharedSQLite.Lock()
	refs := sharedSQLite.stores[key].refs
	sharedSQLite.Unlock()
	if refs != 2 {
		t.Fatalf("shared refs = %d, want 2", refs)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("first close failed: %v", err)
	}
	if got := queryInt(t, second.DB().Write(), `SELECT COUNT(*) FROM migrate`); got == 0 {
		t.Fatal("second handle stopped working after closing first handle")
	}

	sharedSQLite.Lock()
	refs = sharedSQLite.stores[key].refs
	sharedSQLite.Unlock()
	if refs != 1 {
		t.Fatalf("shared refs after first close = %d, want 1", refs)
	}

	if err := second.Close(); err != nil {
		t.Fatalf("second close failed: %v", err)
	}

	sharedSQLite.Lock()
	_, exists := sharedSQLite.stores[key]
	sharedSQLite.Unlock()
	if exists {
		t.Fatal("shared sqlite store was not released after the last close")
	}
}

func schemaObjectExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()

	var count int64
	err := db.QueryRow(`
		SELECT COUNT(*)
		FROM sqlite_master
		WHERE name = ?
	`, name).Scan(&count)
	if err != nil {
		t.Fatalf("query sqlite_master for %q failed: %v", name, err)
	}

	return count > 0
}

func queryInt(t *testing.T, db *sql.DB, query string, args ...any) int64 {
	t.Helper()

	var value int64
	if err := db.QueryRow(query, args...).Scan(&value); err != nil {
		t.Fatalf("query %q failed: %v", query, err)
	}

	return value
}

func queryString(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()

	var value string
	if err := db.QueryRow(query, args...).Scan(&value); err != nil {
		t.Fatalf("query %q failed: %v", query, err)
	}

	return value
}

func TestMeasurementTransportAccountingMigratesLegacyBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := sql.Open(driverName, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := bootstrapBase(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if m.Version >= 20 {
			break
		}
		if err := applyMigration(t.Context(), db, m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO node_speed_budget(id,day,reserved_bytes) VALUES(1,123,456)`); err != nil {
		t.Fatal(err)
	}
	if err := Bootstrap(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if got := queryInt(t, db, `SELECT accounting_version FROM node_speed_budget`); got != 1 {
		t.Fatal(got)
	}
	if got := queryInt(t, db, `SELECT reserved_bytes FROM node_speed_budget`); got != 456 {
		t.Fatal(got)
	}
	if err := Bootstrap(t.Context(), db); err != nil {
		t.Fatal("migration not idempotent", err)
	}
}
