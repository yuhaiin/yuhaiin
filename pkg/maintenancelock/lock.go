// Package maintenancelock serializes the operations that stop the service:
// backups, restores and updates. It knows just enough of the update journal to
// keep the other two away from a pending update.
package maintenancelock

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/utils/lockfile"
)

const (
	// Name is the lock that one maintenance operation holds from start to end.
	// Updates guard each journal write with a second lock, because the updated
	// service writes its receipt while the update helper still holds this one.
	Name = ".recovery-maintenance.lock"
	// Journal is the durable state of the last update.
	Journal = ".update-operation.json"
	// MaxJournalBytes limits Journal.
	MaxJournalBytes = 2 << 20
)

// Acquire takes the lock, or fails with EWOULDBLOCK when it is held.
func Acquire(directory string) (*os.File, error) {
	return lockfile.Acquire(filepath.Join(directory, Name))
}

// Wait takes the lock once its owner lets go, for at most five seconds. A helper
// can start before the service that launched it releases the lock.
func Wait(ctx context.Context, directory string) (*os.File, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		lock, err := Acquire(directory)
		if err == nil || !errors.Is(err, syscall.EWOULDBLOCK) {
			return lock, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Terminal reports whether an update phase is final.
func Terminal(phase string) bool {
	return slices.Contains([]string{"completed", "failed", "manual_recovery", "recovered"}, phase)
}

// ReadJournal returns the update journal, or nil when no update was ever started.
func ReadJournal(directory string) ([]byte, error) {
	path := filepath.Join(directory, Journal)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, errors.New("invalid private update journal")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxJournalBytes+1))
	if err != nil || len(data) > MaxJournalBytes {
		return nil, errors.New("update journal exceeds its limit")
	}
	return data, nil
}

// PendingUpdate reports whether an update is unfinished or waits for a restore,
// and the backup job that it depends on, if any.
func PendingUpdate(directory string) (pending bool, backupJob string, err error) {
	data, err := ReadJournal(directory)
	if err != nil || data == nil {
		return false, "", err
	}
	var journal struct {
		Phase       string `json:"phase"`
		BackupJobID string `json:"backupJobId"`
	}
	if err := json.Unmarshal(data, &journal); err != nil {
		return false, "", errors.New("invalid update journal JSON")
	}
	if Terminal(journal.Phase) && journal.Phase != "manual_recovery" {
		return false, "", nil
	}
	return true, journal.BackupJobID, nil
}

// GuardUpdate fails while an update is pending. Callers hold the lock across
// their own admission.
func GuardUpdate(directory string) error {
	pending, _, err := PendingUpdate(directory)
	if err == nil && pending {
		err = errors.New("an update operation requires completion, cancellation or offline recovery")
	}
	return err
}
