// Package sqldb provides the read/write database handle shared by SQLite-backed
// stores. It depends only on the standard library, so stores do not have to
// import the SQLite driver, migrations or backup machinery.
package sqldb

import (
	"context"
	"database/sql"
	"sync/atomic"
)

// DB pairs a serialized write pool with an optional concurrent read pool. In
// single-connection modes (NFS/DELETE journals, in-memory tests) both are the
// same pool.
//
// Routing is explicit because the query text alone does not decide it:
// INSERT ... RETURNING and PRAGMA statements also go through QueryContext.
//
//   - Use Read for standalone queries and for transactions that only read. The
//     SQLite driver rejects sql.TxOptions.ReadOnly; begin them with nil options
//     and rely on the read pool's query_only connections instead.
//   - Use Write for everything else, including the reads inside a transaction
//     that may write. Such a transaction must never start on Read.
//
// A handle has identity: callers compare *DB values to recognize the same
// database, so share one DB instead of wrapping a pool repeatedly.
type DB struct {
	write *sql.DB
	read  *sql.DB

	fullSync atomic.Bool
}

// New returns a handle over the given pools. A nil read pool falls back to
// write. New returns nil when write is nil, so stores can test for a missing
// database by comparing the handle itself.
func New(write, read *sql.DB) *DB {
	if write == nil {
		return nil
	}
	if read == nil {
		read = write
	}
	return &DB{write: write, read: read}
}

// Single returns a handle which reads and writes through the same pool.
func Single(db *sql.DB) *DB { return New(db, nil) }

// Write returns the serialized write pool, or nil when d is nil.
func (d *DB) Write() *sql.DB {
	if d == nil {
		return nil
	}
	return d.write
}

// Read returns the read pool, or nil when d is nil. It is the write pool in
// single-connection modes.
func (d *DB) Read() *sql.DB {
	if d == nil {
		return nil
	}
	return d.read
}

// RequireFullSync makes every later commit durable before it returns. The
// setting is connection-local in SQLite, so it is also remembered for the
// storage layer to reapply when database/sql replaces the write connection.
func (d *DB) RequireFullSync(ctx context.Context) error {
	d.fullSync.Store(true)
	_, err := d.write.ExecContext(ctx, "PRAGMA synchronous=FULL")
	return err
}

// FullSync reports whether RequireFullSync has been called.
func (d *DB) FullSync() bool { return d != nil && d.fullSync.Load() }
