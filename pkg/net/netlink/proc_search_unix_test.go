//go:build (linux && !android) || darwin

package netlink

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func procSearchFixture(t testing.TB) (string, uint32, uint32) {
	t.Helper()
	root := t.TempDir()
	for pid := 1000; pid < 1032; pid++ {
		p := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(p, "fd"), 0700); err != nil {
			t.Fatal(err)
		}
		for fd := range 64 {
			if err := os.Symlink("socket:[1234]", filepath.Join(p, "fd", strconv.Itoa(fd))); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("/example/program", filepath.Join(p, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(root, "1031", "fd", "63")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[4321]", filepath.Join(root, "1031", "fd", "63")); err != nil {
		t.Fatal(err)
	}
	return root, 4321, uint32(os.Getuid())
}

func TestProcSearchAllocationBudget(t *testing.T) {
	root, inode, uid := procSearchFixture(t)
	lookup := func() {
		path, pid, err := resolveProcessNameByProcSearchAt(root, inode, uid, defaultProcSearchCalls)
		if err != nil || pid != 1031 || path != "/example/program" {
			t.Fatalf("path=%q pid=%d err=%v", path, pid, err)
		}
	}
	lookup()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 10 {
		lookup()
	}
	runtime.ReadMemStats(&after)
	if bytes := (after.TotalAlloc - before.TotalAlloc) / 10; bytes > 4096 {
		t.Fatalf("proc scan allocated %d bytes/query for 32 PIDs / 2048 fds; want <= 4096", bytes)
	}
}

func BenchmarkProcSearch(b *testing.B) {
	root, inode, uid := procSearchFixture(b)
	b.ReportAllocs()
	for b.Loop() {
		path, pid, err := resolveProcessNameByProcSearchAt(root, inode, uid, defaultProcSearchCalls)
		if err != nil || pid != 1031 || path != "/example/program" {
			b.Fatalf("path=%q pid=%d err=%v", path, pid, err)
		}
	}
}

// A lookup for a process that owned a recent socket must not scan the others,
// and a recent PID must never be trusted without checking its sockets.
func TestProcSearchTriesRecentOwnersFirst(t *testing.T) {
	recentProcs = recentPIDs{}
	t.Cleanup(func() { recentProcs = recentPIDs{} })
	root, inode, uid := procSearchFixture(t)
	opens := 0
	calls := defaultProcSearchCalls
	calls.openat = func(fd int, name []byte) (int, error) {
		opens++
		return defaultProcSearchCalls.openat(fd, name)
	}
	find := func(inode uint32) (uint, error) {
		opens = 0
		_, pid, err := resolveProcessNameByProcSearchAt(root, inode, uid, calls)
		return pid, err
	}
	if pid, err := find(inode); err != nil || pid != 1031 {
		t.Fatalf("pid=%d err=%v", pid, err)
	}
	if pid, err := find(inode); err != nil || pid != 1031 || opens != 2 {
		t.Fatalf("recent owner: pid=%d err=%v opens=%d, want 2", pid, err, opens)
	}
	// The socket moves to another process: the recent one no longer has it.
	if err := os.Remove(filepath.Join(root, "1031", "fd", "63")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[4321]", filepath.Join(root, "1005", "fd", "64")); err != nil {
		t.Fatal(err)
	}
	if pid, err := find(inode); err != nil || pid != 1005 {
		t.Fatalf("moved socket: pid=%d err=%v", pid, err)
	}
	if pid, err := find(9999); err == nil {
		t.Fatalf("unknown socket found in %d", pid)
	}
	if opens != 64 {
		t.Fatalf("a miss opened %d directories, want each of 32 processes once", opens)
	}
}

func TestRecentPIDsKeepsDistinctLatest(t *testing.T) {
	var r recentPIDs
	for pid := uint32(1); pid <= 10; pid++ {
		r.add(pid)
	}
	r.add(5)
	if got, want := r.load(), [8]uint32{5, 10, 9, 8, 7, 6, 4, 3}; got != want {
		t.Fatalf("recent = %v, want %v", got, want)
	}
}
