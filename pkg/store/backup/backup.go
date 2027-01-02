package backup

import (
	"context"
	"database/sql"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	contractbackup "github.com/Asutorufa/yuhaiin/pkg/contract/backup"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

type Store struct {
	db *sqldb.DB
}

func New(db *sqldb.DB) *Store {
	return &Store{db: db}
}

func (s *Store) Get(ctx context.Context) (contractbackup.Option, error) {
	if s == nil || s.db == nil {
		return contractbackup.Option{}, errors.New("backup store database is nil")
	}
	return s.load(ctx)
}

// LegacySchedule reports whether the stored settings still ask for the removed
// periodic upload of the configuration. Saving the settings clears them.
func (s *Store) LegacySchedule(ctx context.Context) (bool, error) {
	var scheduled bool
	err := s.db.Read().QueryRowContext(ctx, `SELECT COALESCE(json_extract(data_json,'$.interval'),0)>0 AND COALESCE(json_extract(data_json,'$.s3.enabled'),0) FROM backup_settings WHERE id=1`).Scan(&scheduled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return scheduled, err
}

func (s *Store) Save(ctx context.Context, opt contractbackup.Option) error {
	if s == nil || s.db == nil {
		return errors.New("backup store database is nil")
	}
	if _, managed := secret.FromContext(ctx); !managed {
		return saveBackup(ctx, s.db.Write(), opt)
	}
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var encoded string
	var previous contractbackup.Option
	err = tx.QueryRowContext(ctx, `SELECT data_json FROM backup_settings WHERE id=1`).Scan(&encoded)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		if err := json.Unmarshal([]byte(encoded), &previous); err != nil {
			return err
		}
	}
	merged, err := secret.Merge(ctx, opt, previous)
	if err != nil {
		return err
	}
	if err := saveBackup(ctx, tx, merged); err != nil {
		return err
	}
	return tx.Commit()
}

func saveBackup(ctx context.Context, execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, opt contractbackup.Option) error {
	data, err := json.Marshal(opt)
	if err != nil {
		return fmt.Errorf("encode backup settings failed: %w", err)
	}
	if _, err := execer.ExecContext(ctx, `
		INSERT INTO backup_settings(id, updated_at, data_json)
		VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			updated_at = excluded.updated_at,
			data_json = excluded.data_json
	`, time.Now().Unix(), string(data)); err != nil {
		return fmt.Errorf("save backup settings failed: %w", err)
	}
	return nil
}

func (s *Store) load(ctx context.Context) (contractbackup.Option, error) {
	var data string
	err := s.db.Read().QueryRowContext(ctx, `
		SELECT data_json
		FROM backup_settings
		WHERE id = 1
	`).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return contractbackup.Option{}, nil
	}
	if err != nil {
		return contractbackup.Option{}, fmt.Errorf("query backup settings failed: %w", err)
	}
	var opt contractbackup.Option
	if err := json.Unmarshal([]byte(data), &opt); err != nil {
		return contractbackup.Option{}, fmt.Errorf("decode backup settings failed: %w", err)
	}
	return opt, nil
}
