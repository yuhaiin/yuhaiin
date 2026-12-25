//go:build unix

package disk

import (
	"os"

	"golang.org/x/sys/unix"
)

// mapFile maps a non-empty file. The mapping outlives the file descriptor.
func mapFile(path string, size int) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return unix.Mmap(int(file.Fd()), 0, size, unix.PROT_READ, unix.MAP_SHARED)
}

func unmap(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	return unix.Munmap(data)
}
