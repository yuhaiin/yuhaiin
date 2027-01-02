//go:build (linux && !android) || darwin

package netlink

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Keep the scanner independent of the syscall ABI so it can be exercised with
// a proc-shaped directory fixture on both Linux and Darwin. Names passed to
// these calls are borrowed, NUL-terminated directory entries, never strings.
type procSearchCalls struct {
	openat     func(int, []byte) (int, error)
	readlinkat func(int, []byte, []byte) (int, error)
}

type procSearchBuffers struct {
	pids [8192]byte
	fds  [8192]byte
	link [32]byte
	exe  [4096]byte
}

// recentPIDs holds the last distinct socket owners, most recent first. Most
// connections of a host come from a few processes.
type recentPIDs struct {
	mu   sync.Mutex
	pids [8]uint32 // zero-terminated unless full
}

func (r *recentPIDs) load() [8]uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pids
}

func (r *recentPIDs) add(pid uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.Index(r.pids[:], pid)
	if i < 0 {
		i = len(r.pids) - 1
	}
	copy(r.pids[1:i+1], r.pids[:i])
	r.pids[0] = pid
}

var recentProcs recentPIDs

var procSearchPool = sync.Pool{New: func() any { return new(procSearchBuffers) }}
var procFDName = [...]byte{'f', 'd', 0}
var procExeName = [...]byte{'e', 'x', 'e', 0}
var procNetNSName = [...]byte{'n', 's', '/', 'n', 'e', 't', 0}

func resolveProcessNameByProcSearchAt(root string, inode, uid uint32, calls procSearchCalls) (string, uint, error) {
	return resolveProcessNameInNetNSAt(root, inode, uid, 0, calls)
}

// resolveProcessNameInNetNSAt additionally requires the owner to be a member of
// network namespace netns (its nsfs inode). Zero disables the check.
func resolveProcessNameInNetNSAt(root string, inode, uid uint32, netns uint64, calls procSearchCalls) (string, uint, error) {
	scratch := procSearchPool.Get().(*procSearchBuffers)
	defer procSearchPool.Put(scratch)
	return findProcessInProc(root, inode, uid, netns, calls, scratch)
}

func findProcessInProc(root string, inode, uid uint32, netns uint64, calls procSearchCalls, scratch *procSearchBuffers) (string, uint, error) {
	procFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = unix.Close(procFD) }()

	var expected [32]byte
	target := append(expected[:0], "socket:["...)
	target = strconv.AppendUint(target, uint64(inode), 10)
	target = append(target, ']')
	var expectedNS [32]byte
	namespace := append(expectedNS[:0], "net:["...)
	namespace = strconv.AppendUint(namespace, netns, 10)
	namespace = append(namespace, ']')
	var path string
	var pid uint
	var matchErr error
	// Without a recent owner the whole of /proc is scanned, so try the processes
	// that owned the last sockets first. Everything about them is checked again:
	// a recycled PID is only a wasted attempt.
	tried := recentProcs.load()
	search := func(id uint32, name []byte) bool {
		pidFD, err := calls.openat(procFD, name)
		if err != nil {
			return false
		}
		defer func() { _ = unix.Close(pidFD) }()
		var stat unix.Stat_t
		if unix.Fstat(pidFD, &stat) != nil || stat.Uid != uid {
			return false
		}
		fdFD, err := calls.openat(pidFD, procFDName[:])
		if err != nil {
			return false
		}
		matched, _ := scanProcDirectory(fdFD, scratch.fds[:], func(fdName []byte) bool {
			if _, ok := procNumber(fdName); !ok {
				return false
			}
			n, err := calls.readlinkat(fdFD, fdName, scratch.link[:])
			return err == nil && bytes.Equal(scratch.link[:n], target)
		})
		_ = unix.Close(fdFD)
		if !matched {
			return false
		}
		// The socket inode is already unique; the namespace check rejects an
		// inode that was recycled by another namespace after the diag lookup.
		if netns != 0 {
			n, err := calls.readlinkat(pidFD, procNetNSName[:], scratch.link[:])
			if err != nil || !bytes.Equal(scratch.link[:n], namespace) {
				return false
			}
		}
		// Resolve exe through the already-open PID directory, rather than reopening
		// a /proc/PID path that could now refer to a recycled PID.
		pid = uint(id)
		path, matchErr = readProcExecutable(pidFD, scratch.exe[:], calls)
		recentProcs.add(id)
		return true
	}
	for _, id := range tried {
		if id == 0 {
			break
		}
		var name [11]byte
		if search(id, append(strconv.AppendUint(name[:0], uint64(id), 10), 0)) {
			return path, pid, matchErr
		}
	}
	_, err = scanProcDirectory(procFD, scratch.pids[:], func(name []byte) bool {
		id, ok := procNumber(name)
		return ok && !slices.Contains(tried[:], id) && search(id, name)
	})
	if pid != 0 {
		return path, pid, matchErr
	}
	if err != nil {
		return "", 0, err
	}
	return "", 0, fmt.Errorf("inode %d of uid %d not found", inode, uid)
}

// scanProcDirectory visits names directly in a fixed-size getdents buffer.
// The byte slice includes its terminator and is valid only during visit.
func scanProcDirectory(fd int, buf []byte, visit func([]byte) bool) (bool, error) {
	const nameOffset = int(unsafe.Offsetof(unix.Dirent{}.Name))
	const reclenOffset = int(unsafe.Offsetof(unix.Dirent{}.Reclen))
	for {
		n, err := unix.ReadDirent(fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, err
		}
		if n == 0 {
			return false, nil
		}
		for records := buf[:n]; len(records) != 0; {
			if len(records) < nameOffset+1 {
				return false, unix.EIO
			}
			size := int(binary.NativeEndian.Uint16(records[reclenOffset : reclenOffset+2]))
			if size < nameOffset+1 || size > len(records) {
				return false, unix.EIO
			}
			name := records[nameOffset:size]
			end := bytes.IndexByte(name, 0)
			if end < 0 {
				return false, unix.EIO
			}
			if visit(name[:end+1]) {
				return true, nil
			}
			records = records[size:]
		}
	}
}

func procNumber(name []byte) (uint32, bool) {
	if len(name) < 2 || name[len(name)-1] != 0 {
		return 0, false
	}
	var n uint32
	for _, ch := range name[:len(name)-1] {
		if ch < '0' || ch > '9' {
			return 0, false
		}
		digit := uint32(ch - '0')
		if n > (^uint32(0)-digit)/10 {
			return 0, false
		}
		n = n*10 + digit
	}
	return n, true
}

func readProcExecutable(fd int, buf []byte, calls procSearchCalls) (string, error) {
	for {
		n, err := calls.readlinkat(fd, procExeName[:], buf)
		if err != nil {
			return "", err
		}
		if n < len(buf) {
			return string(buf[:n]), nil
		}
		// readlink silently truncates. Preserve os.Readlink's growing-buffer
		// behavior for long executable paths, without retaining the large buffer.
		if len(buf) >= 1<<20 {
			return "", unix.ENAMETOOLONG
		}
		buf = make([]byte, len(buf)*2)
	}
}
