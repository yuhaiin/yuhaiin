// Package privatefs creates temporary backup material with private access.
package privatefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"
	"uuid"

	"golang.org/x/sys/windows"
)

// Windows ignores Unix mode bits when creating a file. Supply a protected
// DACL at creation, before any plaintext or secret can be written.
func securityAttributes(directory bool) (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	descriptor, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;%s;FA;;;%s)(A;%s;FA;;;SY)", flags, user.User.Sid, flags))
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}, nil
}

// requireACLs refuses a filesystem that ignores the descriptor, such as FAT. It
// must not receive plaintext staging or the backup identity.
func requireACLs(handle windows.Handle) error {
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return err
	}
	if flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return errors.New("backup staging filesystem does not enforce persistent ACLs")
	}
	return nil
}

func MkdirTemp(parent, prefix string) (string, error) {
	if parent == "" {
		parent = os.TempDir()
	}
	attributes, err := securityAttributes(true)
	if err != nil {
		return "", err
	}
	for range 10 {
		path := filepath.Join(parent, prefix+uuid.New().String())
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return "", err
		}
		if err := windows.CreateDirectory(name, attributes); errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			continue
		} else if err != nil {
			return "", err
		}
		handle, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			err = requireACLs(handle)
			err = errors.Join(err, windows.CloseHandle(handle))
		}
		if err != nil {
			_ = os.Remove(path)
			return "", err
		}
		return path, nil
	}
	return "", errors.New("cannot create private backup staging directory")
}

func CreateTemp(parent, prefix string) (*os.File, error) {
	if parent == "" {
		parent = os.TempDir()
	}
	attributes, err := securityAttributes(false)
	if err != nil {
		return nil, err
	}
	for range 10 {
		path := filepath.Join(parent, prefix+uuid.New().String())
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return nil, err
		}
		handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, attributes, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			continue
		}
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(handle), path)
		if err := requireACLs(handle); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return nil, err
		}
		return file, nil
	}
	return nil, errors.New("cannot create private backup file")
}
