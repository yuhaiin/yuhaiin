package android

import (
	"context"
	"database/sql"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	recovery "github.com/Asutorufa/yuhaiin/pkg/app/backup/recovery"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/storage/sqldb"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/storage/sqlite"
)

var appStore Store = &sqlitePreferenceStore{}

type Store interface {
	PutString(key string, value string)
	PutInt(key string, value int32)
	PutBoolean(key string, value bool)
	PutLong(key string, value int64)
	PutFloat(key string, value float32)
	PutBytes(key string, value []byte)
	GetString(key string) string
	GetInt(key string) int32
	GetBoolean(key string) bool
	GetLong(key string) int64
	GetFloat(key string) float32
	GetBytes(key string) []byte
}

func GetStore() Store { return appStore }

// sqlitePreferenceStore is deliberately a thin typed facade over the shared
// application SQLite database. Schema initialization happens before App.Start.
type sqlitePreferenceStore struct {
	mu    sync.RWMutex
	path  string
	store *storagesqlite.Store
}

func newSQLitePreferenceStore(path string) *sqlitePreferenceStore {
	return &sqlitePreferenceStore{path: path}
}

func (s *sqlitePreferenceStore) PutString(key string, value string) { s.put(key, value) }
func (s *sqlitePreferenceStore) PutInt(key string, value int32)     { s.put(key, value) }
func (s *sqlitePreferenceStore) PutBoolean(key string, value bool)  { s.put(key, value) }
func (s *sqlitePreferenceStore) PutLong(key string, value int64)    { s.put(key, value) }
func (s *sqlitePreferenceStore) PutFloat(key string, value float32) { s.put(key, value) }
func (s *sqlitePreferenceStore) PutBytes(key string, value []byte)  { s.put(key, value) }

func (s *sqlitePreferenceStore) GetString(key string) string {
	value, ok := getSQLiteStringPreference(s, key)
	if !ok {
		return defaultStringValue[key]
	}
	return value
}

func (s *sqlitePreferenceStore) GetInt(key string) int32 {
	value, ok := getSQLitePreference[int32](s, key)
	if !ok {
		return defaultIntValue[key]
	}
	return value
}

func (s *sqlitePreferenceStore) GetBoolean(key string) bool {
	value, ok := getSQLitePreference[bool](s, key)
	if !ok {
		return defaultBoolValue[key]
	}
	return value
}

func (s *sqlitePreferenceStore) GetLong(key string) int64 {
	value, _ := getSQLitePreference[int64](s, key)
	return value
}

func (s *sqlitePreferenceStore) GetFloat(key string) float32 {
	value, _ := getSQLitePreference[float32](s, key)
	return value
}

func (s *sqlitePreferenceStore) GetBytes(key string) []byte {
	value, _ := getSQLitePreference[[]byte](s, key)
	return value
}

func (s *sqlitePreferenceStore) put(key string, value any) {
	if err := s.withDB(func(ctx context.Context, db *sqldb.DB) error {
		data, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("marshal android preference %q failed: %w", key, err)
		}
		_, err = db.Write().ExecContext(ctx, `
			INSERT INTO android_extra_preferences(key, value_json, updated_at)
			VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET
				value_json = excluded.value_json,
				updated_at = excluded.updated_at
		`, key, string(data), time.Now().Unix())
		return err
	}); err != nil {
		log.Error("put sqlite android preference failed", "key", key, "err", err)
	}
}

func getSQLitePreference[T any](s *sqlitePreferenceStore, key string) (T, bool) {
	var value T
	data, ok := getSQLitePreferenceJSON(s, key)
	if !ok {
		return value, false
	}
	if err := json.Unmarshal(data, &value); err != nil {
		log.Error("get sqlite android preference failed", "key", key, "err", err)
		return value, false
	}
	return value, true
}

// getSQLiteStringPreference accepts scalar values from the untyped preference
// table. This preserves compatibility with callers that historically requested
// a string for a key that an earlier Android release persisted as a boolean.
func getSQLiteStringPreference(s *sqlitePreferenceStore, key string) (string, bool) {
	data, ok := getSQLitePreferenceJSON(s, key)
	if !ok {
		return "", false
	}

	var value string
	if err := json.Unmarshal(data, &value); err == nil {
		return value, true
	}

	var boolean bool
	if err := json.Unmarshal(data, &boolean); err == nil {
		return strconv.FormatBool(boolean), true
	}
	return "", false
}

func getSQLitePreferenceJSON(s *sqlitePreferenceStore, key string) ([]byte, bool) {
	var data string
	err := s.withDB(func(ctx context.Context, db *sqldb.DB) error {
		if err := db.Read().QueryRowContext(ctx, `
			SELECT value_json FROM android_extra_preferences WHERE key = ?
		`, key).Scan(&data); err != nil {
			return err
		}
		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false
	}
	if err != nil {
		log.Error("read sqlite android preference failed", "key", key, "err", err)
		return nil, false
	}
	return []byte(data), true
}

func (s *sqlitePreferenceStore) withDB(fn func(context.Context, *sqldb.DB) error) error {
	if s == nil || s.path == "" {
		return errors.New("android preference store is not initialized")
	}

	ctx := context.Background()
	for {
		// Keep the database open for the lifetime of this process. Apart from
		// avoiding an Open/Bootstrap cycle for every preference access, this also
		// lets the process-local sqlite store sharing work as intended.
		s.mu.RLock()
		store := s.store
		if store != nil {
			err := fn(ctx, store.DB())
			s.mu.RUnlock()
			return err
		}
		s.mu.RUnlock()

		s.mu.Lock()
		if s.store == nil {
			// Preferences can be requested before App.Start. Do not bootstrap
			// or migrate a pending recovery before its lifecycle coordinator.
			if err := recovery.GuardMaintenance(filepath.Dir(s.path)); err != nil {
				s.mu.Unlock()
				return err
			}
			var err error
			store, err := storagesqlite.Open(ctx, s.path)
			if err != nil {
				s.mu.Unlock()
				return fmt.Errorf("open android preference sqlite failed: %w", err)
			}
			s.store = store
		}
		s.mu.Unlock()
	}
}

func (s *sqlitePreferenceStore) close() error {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		return nil
	}
	err := s.store.Close()
	s.store = nil
	return err
}

func ifOr[T any](a bool, b, c T) T {
	if a {
		return b
	}
	return c
}
