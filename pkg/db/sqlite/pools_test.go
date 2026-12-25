package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	nativesqlite "github.com/yuhaiin/purego-sqlite"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func putMetadata(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, value string,
) error {
	_, err := db.ExecContext(ctx, `INSERT INTO metadata(key,value) VALUES('pool_test',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, value)
	return err
}

const readMetadata = `SELECT value FROM metadata WHERE key='pool_test'`

func TestWALReadersRunBesideWriteTransaction(t *testing.T) {
	store := openTestStore(t)
	db := store.DB()
	if db.Read() == db.Write() {
		t.Fatal("WAL store did not open a read pool")
	}
	if err := putMetadata(t.Context(), db.Write(), "before"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tx, err := db.Write().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := putMetadata(ctx, tx, "after"); err != nil {
		t.Fatal(err)
	}

	// Two read transactions stay open together, so they need two connections
	// besides the one which holds the write lock.
	var ready, done sync.WaitGroup
	release := make(chan struct{})
	for range 2 {
		ready.Add(1)
		done.Go(func() {
			var once sync.Once
			defer once.Do(ready.Done)
			reader, err := db.Read().BeginTx(ctx, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = reader.Rollback() }()
			for range 2 {
				var value string
				if err := reader.QueryRowContext(ctx, readMetadata).Scan(&value); err != nil || value != "before" {
					t.Errorf("snapshot read = %q, %v", value, err)
				}
				once.Do(ready.Done)
				<-release
			}
		})
	}
	ready.Wait()
	if err := tx.Commit(); err != nil {
		t.Error("open readers blocked the writer:", err)
	}
	close(release)
	done.Wait()
	if got := queryString(t, db.Read(), readMetadata); got != "after" {
		t.Fatalf("new reader saw %q", got)
	}
}

func TestReadPoolRejectsWrites(t *testing.T) {
	db := openTestStore(t).DB()
	if err := putMetadata(t.Context(), db.Read(), "x"); !errors.Is(err, nativesqlite.ErrReadOnly) {
		t.Fatalf("write on read pool = %v", err)
	}
	// The setting must survive returning the connection to the pool.
	if err := putMetadata(t.Context(), db.Read(), "x"); !errors.Is(err, nativesqlite.ErrReadOnly) {
		t.Fatalf("second write on read pool = %v", err)
	}
}

func TestVacuumIntoRunsBesideWriteTransaction(t *testing.T) {
	store := openTestStore(t)
	db := store.DB()
	if err := putMetadata(t.Context(), db.Write(), "committed"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tx, err := db.Write().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := putMetadata(ctx, tx, "uncommitted"); err != nil {
		t.Fatal(err)
	}

	// The quote must not terminate a string literal.
	snapshot := filepath.Join(t.TempDir(), "it's a snapshot.db")
	if err := store.VacuumInto(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenSnapshotReader(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if got := queryString(t, reader, readMetadata); got != "committed" {
		t.Fatalf("snapshot contains %q", got)
	}
}

func TestVacuumIntoRequiresOpenStore(t *testing.T) {
	if err := (*Store)(nil).VacuumInto(t.Context(), filepath.Join(t.TempDir(), "x.db")); err == nil {
		t.Fatal("nil store produced a snapshot")
	}
}

func TestCloseCheckpointsWALAfterReaders(t *testing.T) {
	store := openTestStore(t)
	db := store.DB()
	if err := putMetadata(t.Context(), db.Write(), "x"); err != nil {
		t.Fatal(err)
	}
	if got := queryString(t, db.Read(), readMetadata); got != "x" {
		t.Fatalf("read %q", got)
	}
	if db.Read().Stats().Idle == 0 {
		t.Fatal("expected an idle reader at close")
	}
	if info, err := os.Stat(store.Path() + "-wal"); err != nil || info.Size() == 0 {
		t.Fatalf("expected a populated WAL before close: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(store.Path() + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s remains after close: %v", suffix, err)
		}
	}
	if err := db.Read().PingContext(t.Context()); err == nil {
		t.Error("read pool is still open")
	}
}

func TestNFSModeKeepsSingleConnection(t *testing.T) {
	SetNFSMode(true)
	t.Cleanup(func() { SetNFSMode(false) })
	store := openTestStore(t)
	db := store.DB()
	if db.Read() != db.Write() {
		t.Fatal("NFS mode opened a second pool")
	}
	if got := db.Write().Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("NFS mode allows %d connections", got)
	}
	if got := queryString(t, db.Read(), "PRAGMA journal_mode"); got != "delete" {
		t.Fatalf("journal mode %q", got)
	}
	// The exclusive lock would reject a dedicated snapshot connection.
	if err := putMetadata(t.Context(), db.Write(), "nfs"); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(t.TempDir(), "snapshot.db")
	if err := store.VacuumInto(t.Context(), snapshot); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenSnapshotReader(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if got := queryString(t, reader, readMetadata); got != "nfs" {
		t.Fatalf("snapshot contains %q", got)
	}
}

func TestFullSyncSurvivesWriteConnectionReplacement(t *testing.T) {
	db := openTestStore(t).DB()
	if got := queryInt(t, db.Write(), "PRAGMA synchronous"); got != 1 {
		t.Fatalf("initial synchronous = %d", got)
	}
	if err := db.RequireFullSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := queryInt(t, db.Write(), "PRAGMA synchronous"); got != 2 {
		t.Fatalf("synchronous = %d", got)
	}
	conn, err := db.Write().Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// ErrBadConn makes database/sql discard the connection.
	if err := conn.Raw(func(any) error { return driver.ErrBadConn }); !errors.Is(err, driver.ErrBadConn) {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := db.Write().Stats().OpenConnections; got != 0 {
		t.Fatalf("%d connections remain; the replacement is untested", got)
	}
	if got := queryInt(t, db.Write(), "PRAGMA synchronous"); got != 2 {
		t.Fatalf("synchronous after replacement = %d", got)
	}
}

func TestReadPoolSize(t *testing.T) {
	for _, test := range []struct {
		goos string
		lite bool
		cpus int
		want int
	}{
		{"linux", false, 1, 2},
		{"linux", false, 3, 3},
		{"linux", false, 64, 4},
		{"linux", true, 64, 2},
		{"android", false, 8, 2},
		{"ios", false, 8, 2},
	} {
		if got := readPoolSize(test.goos, test.lite, test.cpus); got != test.want {
			t.Errorf("readPoolSize(%q, %v, %d) = %d, want %d", test.goos, test.lite, test.cpus, got, test.want)
		}
	}
}
