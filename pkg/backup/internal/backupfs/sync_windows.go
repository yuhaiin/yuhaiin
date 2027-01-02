package backupfs

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// Sync commits the data of a recovery file before its journal advances.
//
// Windows has no equivalent of syncing a directory. NTFS records namespace
// changes in order in its own journal, so a later rename never survives a crash
// that an earlier one did not.
func Sync(file *os.File) error {
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		return err
	}
	if err := file.Sync(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return err
	}
	// Flushing needs write access, which a handle opened for reading lacks.
	writable, err := os.OpenFile(file.Name(), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	current, err := writable.Stat()
	if err == nil && !os.SameFile(info, current) {
		err = errors.New("recovery file was replaced while being saved")
	}
	if err == nil {
		err = writable.Sync()
	}
	return errors.Join(err, writable.Close())
}
