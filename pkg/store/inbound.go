package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	json "encoding/json/v2"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/log"
)

var ErrNotFound = errors.New("not found")

type InboundStore struct {
	db *sqldb.DB
}

type InboundExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func NewInboundStore(db *sqldb.DB) *InboundStore {
	return &InboundStore{db: db}
}

const selectInbound = `SELECT data_json FROM inbounds_v2 WHERE id=?`

func (s *InboundStore) Save(ctx context.Context, inbound contract.Inbound, updatedAt int64) error {
	if s == nil || s.db == nil {
		return errors.New("inbound store database is nil")
	}
	if updatedAt == 0 {
		updatedAt = time.Now().Unix()
	}
	return SaveInbound(ctx, s.db.Write(), inbound, updatedAt)
}

func SaveInbound(ctx context.Context, execer InboundExecer, inbound contract.Inbound, updatedAt int64) error {
	if handled, err := protectedTransaction(ctx, execer, func(tx any) error { return SaveInbound(ctx, tx.(InboundExecer), inbound, updatedAt) }); handled {
		return err
	}
	merged, err := mergeProtected(ctx, execer, inbound, selectInbound, inbound.ID)
	if err != nil {
		return err
	}
	return writeInbound(ctx, execer, merged, updatedAt)
}

// Update replaces the inbound named id with the result of edit, which gets the
// stored value or a zero one. It returns what was stored.
func (s *InboundStore) Update(ctx context.Context, id string, updatedAt int64, edit func(previous contract.Inbound) (contract.Inbound, error)) (contract.Inbound, error) {
	if s == nil || s.db == nil {
		return contract.Inbound{}, errors.New("inbound store database is nil")
	}
	return updateProtected(ctx, s.db, selectInbound, id, edit, func(tx *sql.Tx, next contract.Inbound) (contract.Inbound, error) {
		if err := writeInbound(ctx, tx, next, updatedAt); err != nil {
			return next, err
		}
		return getInbound(ctx, tx, next.ID)
	})
}

func writeInbound(ctx context.Context, execer InboundExecer, inbound contract.Inbound, updatedAt int64) error {
	if updatedAt == 0 {
		updatedAt = time.Now().Unix()
	}
	if err := inbound.Validate(); err != nil {
		return err
	}
	transportTypes := make([]string, 0, len(inbound.Transports))
	for _, transport := range inbound.Transports {
		transportTypes = append(transportTypes, transport.Type)
	}
	transportTypesJSON, err := json.Marshal(transportTypes)
	if err != nil {
		return fmt.Errorf("encode inbound transport types failed: %w", err)
	}
	dataJSON, err := json.Marshal(inbound)
	if err != nil {
		return fmt.Errorf("encode inbound %q failed: %w", inbound.ID, err)
	}

	if _, err := execer.ExecContext(ctx, `
		INSERT INTO inbounds_v2(
			id,
			name,
			enabled,
			network_type,
			protocol_type,
			transport_types_json,
			updated_at,
			data_json
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			enabled = excluded.enabled,
			network_type = excluded.network_type,
			protocol_type = excluded.protocol_type,
			transport_types_json = excluded.transport_types_json,
			updated_at = excluded.updated_at,
			data_json = excluded.data_json
	`, inbound.ID, inbound.Name, boolToInt(inbound.Enabled), inbound.Network.Type, inbound.Protocol.Type, string(transportTypesJSON), updatedAt, string(dataJSON)); err != nil {
		return fmt.Errorf("save inbound %q failed: %w", inbound.ID, err)
	}
	return nil
}

func (s *InboundStore) Get(ctx context.Context, id string) (contract.Inbound, error) {
	if s == nil || s.db == nil {
		return contract.Inbound{}, errors.New("inbound store database is nil")
	}
	return getInbound(ctx, s.db.Read(), id)
}

func getInbound(ctx context.Context, reader secretRowReader, id string) (contract.Inbound, error) {
	var dataJSON string
	err := reader.QueryRowContext(ctx, `
		SELECT data_json
		FROM inbounds_v2
		WHERE id = ?
	`, id).Scan(&dataJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return contract.Inbound{}, fmt.Errorf("%w: inbound %s", ErrNotFound, id)
	}
	if err != nil {
		return contract.Inbound{}, fmt.Errorf("query inbound %q failed: %w", id, err)
	}

	return decodeInbound(dataJSON)
}

func (s *InboundStore) List(ctx context.Context) ([]contract.Inbound, error) {
	return s.list(ctx, false)
}

func (s *InboundStore) list(ctx context.Context, strict bool) ([]contract.Inbound, error) {
	var items []contract.Inbound
	err := s.walk(ctx, strict, func(item contract.Inbound) error { items = append(items, item); return nil }, nil)
	return items, err
}

// RangeForRecovery follows NodeStore.RangeForRecovery: inbounds the current
// schema cannot use are passed to unsupported instead of aborting the walk.
func (s *InboundStore) RangeForRecovery(ctx context.Context, visit func(contract.Inbound) error, unsupported func(UnsupportedResource) error) error {
	return s.walk(ctx, true, visit, unsupported)
}

func (s *InboundStore) walk(ctx context.Context, strict bool, visit func(contract.Inbound) error, unsupported func(UnsupportedResource) error) error {
	if s == nil || s.db == nil {
		return errors.New("inbound store database is nil")
	}

	rows, err := s.db.Read().QueryContext(ctx, `
		SELECT id, data_json, enabled
		FROM inbounds_v2
		ORDER BY name, id
	`)
	if err != nil {
		return fmt.Errorf("query inbounds failed: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var id, dataJSON string
		var enabled bool
		if err := rows.Scan(&id, &dataJSON, &enabled); err != nil {
			return fmt.Errorf("scan inbound failed: %w", err)
		}
		inbound, err := decodeInbound(dataJSON)
		if strict && err == nil {
			if inbound.ID != id {
				return fmt.Errorf("stored inbound %s identity differs from storage key", id)
			}
			if inbound.Enabled != enabled {
				return fmt.Errorf("stored inbound %s enabled state differs from storage", id)
			} else if enabled {
				err = inbound.Validate()
			} else {
				// Preserve invalid inactive activation options, but only for
				// known resource layouts whose dependencies can be inspected.
				err = inbound.Network.Validate()
				if err == nil {
					err = inbound.Protocol.Validate()
				}
				if err == nil {
					for _, transport := range inbound.Transports {
						if err = transport.Validate(); err != nil {
							break
						}
					}
				}
			}
		}
		if err != nil {
			if strict {
				resource, ok := unsupportedRecoveryResource(id, dataJSON, err)
				if !ok || unsupported == nil {
					return fmt.Errorf("stored inbound %s cannot be inventoried for recovery: %w", id, err)
				}
				if err := unsupported(resource); err != nil {
					return err
				}
				continue
			}
			log.Warn("skip invalid stored inbound", "id", id, "err", err)
			continue
		}
		if err := visit(inbound); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate inbounds failed: %w", err)
	}
	return nil
}

func (s *InboundStore) Delete(ctx context.Context, id string) error {
	if s == nil || s.db == nil {
		return errors.New("inbound store database is nil")
	}

	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	refs, err := InboundReferences(ctx, tx, id)
	if err != nil {
		return err
	}
	if len(refs) > 0 {
		return &ResourceInUseError{References: refs}
	}
	result, err := tx.ExecContext(ctx, `
		DELETE FROM inbounds_v2
		WHERE id = ?
	`, id)
	if err != nil {
		return fmt.Errorf("delete inbound %q failed: %w", id, err)
	}
	if rows, err := result.RowsAffected(); err == nil && rows == 0 {
		return fmt.Errorf("%w: inbound %s", ErrNotFound, id)
	}
	// Statistics are runtime data and not part of config backups. A real
	// inbound deletion, however, removes its counters in this transaction.
	if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_statistics WHERE inbound_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func decodeInbound(dataJSON string) (contract.Inbound, error) {
	var inbound contract.Inbound
	if err := json.Unmarshal([]byte(dataJSON), &inbound); err != nil {
		return contract.Inbound{}, fmt.Errorf("decode inbound failed: %w", err)
	}
	// Reads retain unsupported protocol/network/transport tags so management can
	// show and remove old configurations. Saving and activation validate them.
	return inbound, nil
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
