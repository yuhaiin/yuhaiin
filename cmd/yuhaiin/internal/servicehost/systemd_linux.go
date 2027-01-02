//go:build linux

package servicehost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const systemdUnit = "yuhaiin.service"

// Systemctl and SystemdRun always address the calling process's service manager.
// User managers execute as their own UID/GID and must not request a group switch.
func Systemctl(ctx context.Context, args ...string) ([]byte, error) {
	if os.Geteuid() != 0 {
		args = append([]string{"--user"}, args...)
	}
	return exec.CommandContext(ctx, "systemctl", args...).Output()
}

func SystemdRun(ctx context.Context, args ...string) error {
	if os.Geteuid() != 0 {
		args = append([]string{"--user"}, args...)
	} else {
		args = append([]string{"--uid=" + strconv.Itoa(os.Geteuid()), "--gid=" + strconv.Itoa(os.Getegid())}, args...)
	}
	return exec.CommandContext(ctx, "systemd-run", args...).Run()
}

// Installed is the installed service.
type Installed struct{}

func (Installed) Stop(ctx context.Context) error {
	_, err := Systemctl(ctx, "stop", systemdUnit)
	return err
}

func (Installed) Start(ctx context.Context) error {
	_, err := Systemctl(ctx, "start", systemdUnit)
	return err
}

func (Installed) MainPID(ctx context.Context) (int, error) {
	out, err := Systemctl(ctx, "show", systemdUnit, "--property=MainPID", "--value")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

// UpdateSupported reports whether an update can restart the installed service.
func UpdateSupported(string) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := Systemctl(ctx, "is-active", "--quiet", systemdUnit); err != nil {
		return false, "automatic updates require the installed yuhaiin service"
	}
	return true, ""
}

func (installedRecoveryMaintainer) Supported() (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if os.Geteuid() != 0 {
		out, err := exec.CommandContext(ctx, "loginctl", "show-user", strconv.Itoa(os.Geteuid()), "--property=Linger", "--value").Output()
		if err != nil || strings.TrimSpace(string(out)) != "yes" {
			return false, "automatic recovery requires lingering for the systemd user manager; use offline recovery or enable lingering"
		}
	}
	if pid, err := (Installed{}).MainPID(ctx); err != nil || pid != os.Getpid() {
		return false, "full backup maintenance requires this process to own the installed systemd yuhaiin.service; use offline recovery otherwise"
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false, "systemd-run is unavailable; use offline recovery"
	}
	return true, ""
}

func launch(ctx context.Context, directory, id string, timeout time.Duration, task task) error {
	if !validTaskID(id) {
		return errors.New("invalid maintenance identifier")
	}
	directory, err := filepath.Abs(directory)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	quote := func(value string) string { return strconv.Quote(strings.ReplaceAll(value, "%", "%%")) }
	// ExecStopPost belongs to the independent transient unit. It also runs if
	// the helper crashes or reaches RuntimeMaxSec, when Go defers cannot run.
	if err := SystemdRun(ctx, "--quiet", "--no-block", "--collect", "--unit="+task.unit+id,
		"--property=Type=exec", "--property=RuntimeMaxSec="+strconv.FormatInt(int64(timeout/time.Second), 10),
		"--property=ExecStopPost=:"+quote(exe)+" "+task.recovery+" "+quote(directory)+" "+id,
		exe, task.action, directory, id); err != nil {
		return fmt.Errorf("could not launch the independent maintenance unit: %w", err)
	}
	return nil
}
