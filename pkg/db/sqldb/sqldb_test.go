package sqldb

import (
	"database/sql"
	"testing"
)

func TestHandlePools(t *testing.T) {
	write, read := new(sql.DB), new(sql.DB)
	if db := New(write, read); db.Write() != write || db.Read() != read {
		t.Fatal("New mixed up its pools")
	}
	if db := New(write, nil); db.Write() != write || db.Read() != write {
		t.Fatal("New did not fall back to the write pool")
	}
	if db := Single(write); db.Write() != write || db.Read() != write {
		t.Fatal("Single did not share its pool")
	}
}

func TestMissingDatabaseIsNil(t *testing.T) {
	if New(nil, new(sql.DB)) != nil || Single(nil) != nil {
		t.Fatal("a handle without a write pool must be nil")
	}
	var db *DB
	if db.Write() != nil || db.Read() != nil || db.FullSync() {
		t.Fatal("nil handle exposed a pool")
	}
}
