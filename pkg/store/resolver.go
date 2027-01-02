package store

import (
	"context"
	"database/sql"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	contractresolver "github.com/Asutorufa/yuhaiin/pkg/contract/resolver"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/log"
)

type ResolverStore struct {
	db *sqldb.DB
}

type ResolverExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func NewResolverStore(db *sqldb.DB) *ResolverStore {
	return &ResolverStore{db: db}
}

func (s *ResolverStore) List(ctx context.Context) ([]contractresolver.Resolver, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("resolver store database is nil")
	}
	rows, err := s.db.Read().QueryContext(ctx, `
		SELECT id, data_json
		FROM resolvers_v2
		ORDER BY id
	`)
	if err != nil {
		return nil, fmt.Errorf("query resolver contracts failed: %w", err)
	}
	defer rows.Close()

	var out []contractresolver.Resolver
	for rows.Next() {
		var id, dataJSON string
		if err := rows.Scan(&id, &dataJSON); err != nil {
			return nil, fmt.Errorf("scan resolver contract failed: %w", err)
		}
		resolver, err := decodeResolver(dataJSON)
		if err != nil {
			log.Warn("skip invalid stored resolver", "id", id, "err", err)
			continue
		}
		out = append(out, resolver)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate resolver contracts failed: %w", err)
	}
	return out, nil
}

func (s *ResolverStore) Get(ctx context.Context, id string) (contractresolver.Resolver, error) {
	if s == nil || s.db == nil {
		return contractresolver.Resolver{}, errors.New("resolver store database is nil")
	}
	return getResolver(ctx, s.db.Read(), id)
}

func getResolver(ctx context.Context, reader secretRowReader, id string) (contractresolver.Resolver, error) {
	var dataJSON string
	err := reader.QueryRowContext(ctx, `SELECT data_json FROM resolvers_v2 WHERE id = ?`, id).Scan(&dataJSON)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return contractresolver.Resolver{}, fmt.Errorf("%w: resolver %s not found", ErrNotFound, id)
	case err != nil:
		return contractresolver.Resolver{}, fmt.Errorf("query resolver %q failed: %w", id, err)
	}
	return decodeResolver(dataJSON)
}

const selectResolver = `SELECT data_json FROM resolvers_v2 WHERE id=?`

func (s *ResolverStore) Save(ctx context.Context, resolver contractresolver.Resolver, updatedAt int64) error {
	if s == nil || s.db == nil {
		return errors.New("resolver store database is nil")
	}
	return SaveResolver(ctx, s.db.Write(), resolver, updatedAt)
}

func SaveResolver(ctx context.Context, execer ResolverExecer, resolver contractresolver.Resolver, updatedAt int64) error {
	if handled, err := protectedTransaction(ctx, execer, func(tx any) error { return SaveResolver(ctx, tx.(ResolverExecer), resolver, updatedAt) }); handled {
		return err
	}
	merged, err := mergeProtected(ctx, execer, resolver, selectResolver, resolver.ID)
	if err != nil {
		return err
	}
	return writeResolver(ctx, execer, merged, updatedAt)
}

// Update replaces the resolver named id with the result of edit, which gets the
// stored value or a zero one. It returns what was stored.
func (s *ResolverStore) Update(ctx context.Context, id string, updatedAt int64, edit func(previous contractresolver.Resolver) (contractresolver.Resolver, error)) (contractresolver.Resolver, error) {
	if s == nil || s.db == nil {
		return contractresolver.Resolver{}, errors.New("resolver store database is nil")
	}
	return updateProtected(ctx, s.db, selectResolver, id, edit, func(tx *sql.Tx, next contractresolver.Resolver) (contractresolver.Resolver, error) {
		if err := writeResolver(ctx, tx, next, updatedAt); err != nil {
			return next, err
		}
		return getResolver(ctx, tx, next.ID)
	})
}

func writeResolver(ctx context.Context, execer ResolverExecer, resolver contractresolver.Resolver, updatedAt int64) error {
	resolver = normalizeResolver(resolver)
	if err := resolver.Validate(); err != nil {
		return err
	}
	if updatedAt == 0 {
		updatedAt = time.Now().Unix()
	}
	dataJSON, err := json.Marshal(resolver)
	if err != nil {
		return fmt.Errorf("encode resolver %q failed: %w", resolver.ID, err)
	}
	if _, err := execer.ExecContext(ctx, `
		INSERT INTO resolvers_v2(id, resolver_type, host, updated_at, data_json)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			resolver_type = excluded.resolver_type,
			host = excluded.host,
			updated_at = excluded.updated_at,
			data_json = excluded.data_json
	`, resolver.ID, resolver.Type, resolver.Host, updatedAt, string(dataJSON)); err != nil {
		return fmt.Errorf("upsert resolver %q failed: %w", resolver.ID, err)
	}
	return nil
}

func (s *ResolverStore) Delete(ctx context.Context, id string) error {
	if s == nil || s.db == nil {
		return errors.New("resolver store database is nil")
	}
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	refs, err := ResolverReferences(ctx, tx, id)
	if err != nil {
		return err
	}
	if len(refs) > 0 {
		return &ResourceInUseError{References: refs}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM resolvers_v2 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete resolver %q failed: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: resolver %s not found", ErrNotFound, id)
	}
	return tx.Commit()
}

func decodeResolver(dataJSON string) (contractresolver.Resolver, error) {
	var resolver contractresolver.Resolver
	if err := json.Unmarshal([]byte(dataJSON), &resolver); err != nil {
		return contractresolver.Resolver{}, fmt.Errorf("decode resolver contract failed: %w", err)
	}
	resolver = normalizeResolver(resolver)
	if err := resolver.Validate(); err != nil {
		return contractresolver.Resolver{}, err
	}
	return resolver, nil
}

func normalizeResolver(resolver contractresolver.Resolver) contractresolver.Resolver {
	resolver.ID = strings.TrimSpace(resolver.ID)
	resolver.Name = strings.TrimSpace(resolver.Name)
	if resolver.Name == "" {
		resolver.Name = resolver.ID
	}
	if strings.TrimSpace(resolver.Type) == "" {
		resolver.Type = "udp"
	}
	if resolver.Type == "system" {
		resolver.System = true
		if strings.TrimSpace(resolver.Host) == "" {
			resolver.Host = "system default"
		}
	}
	return resolver
}
