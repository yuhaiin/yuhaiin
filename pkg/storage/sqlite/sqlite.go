package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/storage/sqldb"
)

type Store struct {
	shared *sharedStore
	closed bool
}

// BackendName reports the SQLite implementation selected at build time.
func BackendName() string { return backendName }

// DriverName reports the database/sql driver name selected at build time.
func DriverName() string { return driverName }

type sharedStore struct {
	path   string
	schema string
	db     *sqldb.DB
	refs   int
}

var sharedSQLite = struct {
	sync.Mutex
	stores map[string]*sharedStore
}{
	stores: map[string]*sharedStore{},
}

func Open(ctx context.Context, path string) (*Store, error) {
	return open(ctx, path, "configuration", Bootstrap)
}

func open(ctx context.Context, path, schema string, bootstrap func(context.Context, *sql.DB) error) (*Store, error) {
	if path == "" {
		return nil, errors.New("sqlite path is empty")
	}

	path, err := canonicalPath(path)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create sqlite directory failed: %w", err)
	}
	// State may contain the local Gateway CA signer. Restrict the database before
	// SQLite opens it so journals inherit private file permissions as well.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create private sqlite file: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := os.Chmod(path+suffix, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	sharedSQLite.Lock()
	defer sharedSQLite.Unlock()

	if shared := sharedSQLite.stores[path]; shared != nil {
		if shared.schema != schema {
			return nil, errors.New("sqlite database is already open with a different schema")
		}
		shared.refs++
		return &Store{shared: shared}, nil
	}

	db, err := sql.Open(driverName, path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite failed: %w", err)
	}

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := checkStoreCompatibility(ctx, db, schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Preflight must finish before Init can change journal mode or other PRAGMAs.
	if err := db.Close(); err != nil {
		return nil, err
	}
	// The write pool outlives this function but is opened before the handle which
	// records later durability requirements.
	var handle atomic.Pointer[sqldb.DB]
	db, err = openConfiguredStore(path, schema, func() bool { return handle.Load().FullSync() })
	if err != nil {
		return nil, err
	}
	if err := bootstrap(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Readers join only after the writer has enabled WAL and applied every
	// migration.
	read, err := openReaders(ctx, path, db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	shared := &sharedStore{
		path:   path,
		schema: schema,
		db:     sqldb.New(db, read),
		refs:   1,
	}
	handle.Store(shared.db)
	sharedSQLite.stores[path] = shared

	return &Store{shared: shared}, nil
}

// openReaders returns nil when the database must keep a single connection. SQLite
// reports the journal mode it actually selected: a filesystem without shared
// memory silently keeps a rollback journal, where readers would block commits.
func openReaders(ctx context.Context, path string, write *sql.DB) (*sql.DB, error) {
	if NFSMode() {
		return nil, nil
	}
	var mode string
	if err := write.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return nil, fmt.Errorf("read sqlite journal mode: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		return nil, nil
	}
	return openReadPool(path)
}

func canonicalPath(path string) (string, error) {
	path = filepath.Clean(path)
	if filepath.IsAbs(path) {
		return path, nil
	}

	path, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve sqlite path failed: %w", err)
	}
	return path, nil
}

// DB returns the shared read/write handle. Every Store opened on the same path
// returns the same value.
func (s *Store) DB() *sqldb.DB {
	if s == nil || s.shared == nil {
		return nil
	}
	return s.shared.db
}

func (s *Store) Path() string {
	if s == nil || s.shared == nil {
		return ""
	}
	return s.shared.path
}

func (s *Store) Close() error {
	if s == nil || s.shared == nil || s.closed {
		return nil
	}

	sharedSQLite.Lock()
	defer sharedSQLite.Unlock()

	s.closed = true
	s.shared.refs--
	if s.shared.refs > 0 {
		return nil
	}

	delete(sharedSQLite.stores, s.shared.path)
	return s.shared.close()
}

// close releases readers first, so the writer is the final connection and can
// checkpoint and remove the WAL. A query_only connection cannot do either.
func (s *sharedStore) close() error {
	var err error
	if read := s.db.Read(); read != s.db.Write() {
		err = read.Close()
	}
	return errors.Join(err, s.db.Write().Close())
}

// VacuumInto writes a compacted snapshot of the committed database to path. In
// WAL mode it uses its own short-lived connection, so a long copy blocks neither
// the write pool nor the read pool. The read pool itself cannot run it, because
// SQLite rejects VACUUM INTO on query_only connections.
func (s *Store) VacuumInto(ctx context.Context, path string) (err error) {
	db := s.DB()
	if db == nil {
		return errors.New("sqlite store is not open")
	}
	source := db.Write()
	if db.Read() != source {
		source, err = openSnapshotSource(s.shared.path, s.shared.schema == "management" || db.FullSync())
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, source.Close()) }()
	}
	if _, err := source.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return fmt.Errorf("vacuum sqlite database into snapshot: %w", err)
	}
	return nil
}

func Bootstrap(ctx context.Context, db *sql.DB) error {
	if err := checkStoreCompatibility(ctx, db, "configuration"); err != nil {
		return err
	}
	if err := bootstrapBase(ctx, db); err != nil {
		return err
	}

	applied, err := loadAppliedVersions(ctx, db)
	if err != nil {
		return err
	}

	for _, migration := range migrations {
		if _, ok := applied[migration.Version]; ok {
			continue
		}

		if err := applyMigration(ctx, db, migration); err != nil {
			return err
		}
	}

	return nil
}

func configure(ctx context.Context, db *sql.DB) error {
	for _, stmt := range sqlitePragmas() {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("configure sqlite with %q failed: %w", stmt, err)
		}
	}

	return nil
}

func bootstrapBase(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite bootstrap transaction failed: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS metadata (
			key   TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS migrate (
			version     INTEGER PRIMARY KEY,
			name        TEXT NOT NULL,
			applied_at  INTEGER NOT NULL
		)`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("execute bootstrap statement failed: %w", err)
		}
	}

	if err := ensureMetadataDefaults(ctx, tx); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite bootstrap transaction failed: %w", err)
	}

	return nil
}

func ensureMetadataDefaults(ctx context.Context, execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
},
) error {
	now := strconv.FormatInt(time.Now().Unix(), 10)

	if _, err := execer.ExecContext(ctx, `
		INSERT INTO metadata(key, value)
		VALUES ('created_at', ?)
		ON CONFLICT(key) DO NOTHING
	`, now); err != nil {
		return fmt.Errorf("ensure metadata created_at failed: %w", err)
	}

	return nil
}

func loadAppliedVersions(ctx context.Context, db *sql.DB) (map[int]struct{}, error) {
	rows, err := db.QueryContext(ctx, `SELECT version FROM migrate`)
	if err != nil {
		return nil, fmt.Errorf("query applied sqlite migrations failed: %w", err)
	}
	defer rows.Close()

	applied := make(map[int]struct{})
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("scan applied sqlite migration failed: %w", err)
		}
		applied[version] = struct{}{}
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate applied sqlite migrations failed: %w", err)
	}

	return applied, nil
}

func applyMigration(ctx context.Context, db *sql.DB, migration Migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite migration %d failed: %w", migration.Version, err)
	}
	defer func() { _ = tx.Rollback() }()

	for index, stmt := range migration.Statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf(
				"execute sqlite migration %d statement %d failed%s: %w",
				migration.Version,
				index+1,
				sqliteErrorDetails(err),
				err,
			)
		}
	}
	if migration.Transform != nil {
		if err := migration.Transform(ctx, tx); err != nil {
			return fmt.Errorf("transform sqlite migration %d: %w", migration.Version, err)
		}
	}

	now := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO migrate(version, name, applied_at)
		VALUES (?, ?, ?)
	`, migration.Version, migration.Name, now); err != nil {
		return fmt.Errorf("record sqlite migration %d failed: %w", migration.Version, err)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO metadata(key, value)
		VALUES ('schema_version', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, strconv.Itoa(migration.Version)); err != nil {
		return fmt.Errorf("update sqlite schema_version metadata failed: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite migration %d failed: %w", migration.Version, err)
	}

	return nil
}
