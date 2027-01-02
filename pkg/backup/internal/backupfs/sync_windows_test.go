package backupfs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsSyncDirectory(t *testing.T) {
	if err := SyncDirectory(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

// Recovery saves existing originals through read-only handles, which Windows
// refuses to flush.
func TestWindowsSyncReadOnlyHandle(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "original.key"), []byte("old identity fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	file, err := root.Open("original.key")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := Sync(file); err != nil {
		t.Fatal(err)
	}
}
