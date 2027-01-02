package store

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"

	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

type secretRowReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// readStored decodes the single JSON column selected by statement. It returns
// the zero value when no row matches.
func readStored[T any](ctx context.Context, reader secretRowReader, statement string, args ...any) (T, error) {
	var encoded string
	var previous T
	err := reader.QueryRowContext(ctx, statement, args...).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return previous, nil
	}
	if err != nil {
		return previous, err
	}
	return previous, json.Unmarshal([]byte(encoded), &previous)
}

// Called within the existing write transaction, so concurrent password edits
// cannot race a metadata-only save into restoring an older secret.
func mergeProtected[T any](ctx context.Context, query any, next T, statement string, args ...any) (T, error) {
	if _, managed := secret.FromContext(ctx); !managed {
		return next, nil
	}
	var zero T
	reader, ok := query.(secretRowReader)
	if !ok {
		return zero, errors.New("protected configuration requires transactional reads")
	}
	previous, err := readStored[T](ctx, reader, statement, args...)
	if err != nil {
		return zero, err
	}
	return secret.Merge(ctx, next, previous)
}

// updateProtected runs edit on the stored value and writes its result in one
// transaction. edit receives the zero value when nothing is stored, merges the
// caller's request itself, and must not use this database.
func updateProtected[T any](ctx context.Context, db *sqldb.DB, statement, id string, edit func(previous T) (T, error), write func(*sql.Tx, T) (T, error)) (T, error) {
	var zero T
	tx, err := db.Write().BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback() }()
	previous, err := readStored[T](ctx, tx, statement, id)
	if err != nil {
		// An entry this version cannot decode may still be replaced locally.
		// A managed caller cannot, because its secrets could not be checked.
		if _, managed := secret.FromContext(ctx); managed || ctx.Err() != nil {
			return zero, err
		}
		previous = zero
	}
	next, err := edit(previous)
	if err != nil {
		return zero, err
	}
	if next, err = write(tx, next); err != nil {
		return zero, err
	}
	return next, tx.Commit()
}

// Direct DB entry points acquire a transaction for protected writes. Callers
// already inside a transaction retain ownership of their commit/rollback.
func protectedTransaction(ctx context.Context, exec any, write func(any) error) (bool, error) {
	if _, managed := secret.FromContext(ctx); !managed {
		return false, nil
	}
	beginner, ok := exec.(interface {
		BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
	})
	if !ok {
		return false, nil
	}
	tx, err := beginner.BeginTx(ctx, nil)
	if err != nil {
		return true, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := write(tx); err != nil {
		return true, err
	}
	return true, tx.Commit()
}
