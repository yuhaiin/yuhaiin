//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/update/compatibility"
	updatemaintenance "github.com/Asutorufa/yuhaiin/pkg/update/maintenance"
)

// The databases may be migrated once the target of an update ran. The service
// must then exit before it opens them, whichever executable is installed.
func TestFailedUpdateRefusesStartup(t *testing.T) {
	directory, binaries := t.TempDir(), t.TempDir()
	describe := func(name string) compatibility.Manifest {
		path := filepath.Join(binaries, name)
		if err := os.WriteFile(path, []byte(name+" executable"), 0700); err != nil {
			t.Fatal(err)
		}
		m, err := compatibility.Describe(t.Context(), path, runtime.GOOS, runtime.GOARCH)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	record := updatemaintenance.Record{ID: uuid.New().String(), Source: describe("yuhaiin"), Target: describe("yuhaiin-update-target"),
		TargetPath: filepath.Join(binaries, "yuhaiin"), StagedPath: filepath.Join(binaries, "yuhaiin-update-target"), AllowNoPoint: true}
	if err := updatemaintenance.Begin(t.Context(), directory, record); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"capturing", "backup_ready", "swapping", "starting", "manual_recovery"} {
		if err := updatemaintenance.SetPhase(t.Context(), directory, record.ID, phase, "startup_failed_no_recovery_point"); err != nil {
			t.Fatal(err)
		}
	}
	err := run([]string{"-path", directory, "-host", "127.0.0.1:0", "-https=false"})
	if err == nil || !strings.Contains(err.Error(), record.ID) {
		t.Fatal("startup did not report the failed update", err)
	}
	for _, file := range []string{"state.db", "management.db", "management-tls.pem"} {
		if _, err := os.Stat(filepath.Join(directory, file)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refused startup opened deployment data", file)
		}
	}
}
