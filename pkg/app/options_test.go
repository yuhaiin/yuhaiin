package app

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
)

type testStateStore struct {
	db *sqldb.DB
}

func (s testStateStore) SQLDB(context.Context) (*sqldb.DB, error) { return s.db, nil }

func TestCompactStateStoreVacuum(t *testing.T) {
	ctx := t.Context()
	store, err := storagesqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := store.DB().Write().ExecContext(ctx, `CREATE TABLE vacuum_test(data BLOB)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Write().ExecContext(ctx, `INSERT INTO vacuum_test VALUES (zeroblob(1048576))`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Write().ExecContext(ctx, `DELETE FROM vacuum_test`); err != nil {
		t.Fatal(err)
	}

	var freeBefore int
	if err := store.DB().Write().QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&freeBefore); err != nil {
		t.Fatal(err)
	}
	if freeBefore == 0 {
		t.Fatal("expected deleted pages before vacuum")
	}

	if err := compactStateStore(ctx, testStateStore{db: store.DB()}); err != nil {
		t.Fatal(err)
	}

	var freeAfter int
	if err := store.DB().Write().QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&freeAfter); err != nil {
		t.Fatal(err)
	}
	if freeAfter != 0 {
		t.Fatalf("freelist_count after vacuum = %d, want 0", freeAfter)
	}
}
