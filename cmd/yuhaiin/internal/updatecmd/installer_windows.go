//go:build windows

package updatecmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Asutorufa/yuhaiin/internal/version"
	"github.com/Asutorufa/yuhaiin/pkg/backup/recovery"
	"github.com/Asutorufa/yuhaiin/pkg/maintenancelock"
	updatepkg "github.com/Asutorufa/yuhaiin/pkg/update"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// serviceSupported reports whether the installed service runs. Windows has no
// job that could supervise an update, so the helper swaps the executable without
// a journal, and only for targets that need no database migration.
func serviceSupported(string) (bool, string) {
	m, err := mgr.Connect()
	if err != nil {
		return false, "Windows service manager is unavailable"
	}
	defer m.Disconnect()
	s, err := m.OpenService("Yuhaiin")
	if err != nil {
		return false, "automatic updates require the installed yuhaiin service"
	}
	defer s.Close()
	state, err := s.Query()
	if err != nil || state.State != svc.Running {
		return false, "yuhaiin service is not running"
	}
	return true, ""
}

func (u *serviceUpdateInstaller) Start(ctx context.Context, staged string) error {
	if _, _, err := updatepkg.InspectStagedCompatibility(ctx, staged, u.dataDir); err != nil {
		return err
	}
	if filepath.Dir(staged) != filepath.Dir(u.target) {
		return errors.New("update must be staged beside the installed executable")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return exec.Command(exe, "update-helper", u.target, staged, u.dataDir).Start()
}

func Install(args []string) error {
	if len(args) != 3 {
		return errors.New("update-helper requires target and staged paths")
	}
	target, staged, dataDir := args[0], args[1], args[2]
	if err := validateUpdateStaging(target, staged); err != nil {
		return err
	}
	defer os.Remove(staged)
	defer os.Remove(staged + ".update.json")
	maintenance, err := maintenancelock.Wait(context.Background(), dataDir)
	if err != nil {
		return err
	}
	defer maintenance.Close()
	if err := recovery.GuardServiceMaintenance(context.Background(), dataDir); err != nil {
		return err
	}
	if _, _, err := updatepkg.InspectStagedCompatibility(context.Background(), staged, dataDir); err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService("Yuhaiin")
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil {
		return fmt.Errorf("stop service: %w", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	stopped := false
	for time.Now().Before(deadline) {
		state, err := s.Query()
		if err == nil && state.State == svc.Stopped {
			stopped = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !stopped {
		return errors.New("timeout waiting for Windows service to stop")
	}
	if _, _, err := updatepkg.InspectStagedCompatibility(context.Background(), staged, dataDir); err != nil {
		_ = s.Start()
		return err
	}
	if _, err := updatepkg.SaveHistory(dataDir, target, version.Version, version.GitCommit); err != nil {
		_ = s.Start()
		return fmt.Errorf("preserve current executable: %w", err)
	}
	backup := target + ".update-backup"
	_ = os.Remove(backup)
	if err := os.Rename(target, backup); err != nil {
		_ = s.Start()
		return err
	}
	if err := os.Rename(staged, target); err != nil {
		_ = os.Rename(backup, target)
		_ = s.Start()
		return err
	}
	if err := s.Start(); err != nil {
		_ = os.Remove(target)
		_ = os.Rename(backup, target)
		_ = s.Start()
		return fmt.Errorf("start service: %w", err)
	}
	if err := updatepkg.PruneHistory(dataDir, target); err != nil {
		// A failed prune must not make the successfully restarted service unusable.
		fmt.Fprintln(os.Stderr, "prune update history:", err)
	}
	_ = os.Remove(backup)
	return nil
}

// validateUpdateStaging keeps the helper's cleanup to files of the updater.
func validateUpdateStaging(target, staged string) error {
	name := filepath.Base(staged)
	if !filepath.IsAbs(target) || !filepath.IsAbs(staged) || filepath.Dir(target) != filepath.Dir(staged) ||
		(!strings.HasPrefix(name, "yuhaiin-update-") && !strings.HasPrefix(name, ".yuhaiin-rollback-")) {
		return errors.New("update helper requires its private managed staging beside the installed executable")
	}
	return nil
}

func ProtectedInstall([]string) error {
	return errors.New("protected update host is unavailable; use offline recovery")
}

func RecoverProtected([]string) error {
	return errors.New("protected update host is unavailable; use offline recovery")
}
