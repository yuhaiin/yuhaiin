package disk

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// mapFile maps a non-empty file. The view outlives both handles, but Windows
// refuses to remove the file until the view is unmapped.
func mapFile(path string, size int) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	mapping, err := windows.CreateFileMapping(windows.Handle(file.Fd()), nil, windows.PAGE_READONLY, 0, 0, nil)
	if err != nil {
		return nil, os.NewSyscallError("CreateFileMapping", err)
	}
	defer func() { _ = windows.CloseHandle(mapping) }()
	view, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_READ, 0, 0, uintptr(size))
	if err != nil {
		return nil, os.NewSyscallError("MapViewOfFile", err)
	}
	// The view is not Go memory, so reinterpreting its address is safe; going
	// through a pointer to it keeps vet from assuming otherwise.
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&view)), size), nil
}

func unmap(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	return os.NewSyscallError("UnmapViewOfFile", windows.UnmapViewOfFile(uintptr(unsafe.Pointer(&data[0]))))
}
