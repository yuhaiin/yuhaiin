//go:build darwin

package servicehost

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/utils/atomicfile"
)

const (
	launchdTaskPrefix   = "com.asutorufa.yuhaiin.maintenance."
	launchdServiceLabel = "com.asutorufa.yuhaiin"
)

// launchdSettings selects the launchd domain; tests use an unprivileged one.
type launchdSettings struct {
	domain, plistDirectory string
	environment            map[string]string
}

func systemLaunchd() launchdSettings {
	return launchdSettings{domain: "system", plistDirectory: "/Library/LaunchDaemons"}
}

func (s launchdSettings) job(label string) launchdJob {
	return launchdJob{domain: s.domain, label: label, plist: filepath.Join(s.plistDirectory, label+".plist")}
}

// installedExecutable returns the program of an installed job, which must serve
// this data directory.
func (j launchdJob) installedExecutable(ctx context.Context, dataDirectory string) (string, error) {
	// plutil also accepts installed XML with a leading newline and binary plists.
	data, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", j.plist).Output()
	if err != nil {
		return "", err
	}
	var p struct {
		Label, Program, UserName string
		ProgramArguments         []string
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return "", err
	}
	if p.Label != j.label || len(p.ProgramArguments) == 0 ||
		(p.Program != "" && p.Program != p.ProgramArguments[0]) ||
		(j.domain == "system" && p.UserName != "" && p.UserName != "root") {
		return "", errors.New("installed launchd service identity differs")
	}
	executable := p.ProgramArguments[0]
	if !filepath.IsAbs(executable) {
		return "", errors.New("installed launchd executable must be absolute")
	}
	directory := "/Library/Application Support/yuhaiin"
	args := p.ProgramArguments[1:]
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	seen := false
	for i := 0; i < len(args); i++ {
		name, value, equal := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		if name != "path" && name != "p" {
			continue
		}
		if seen {
			return "", errors.New("ambiguous installed data directory")
		}
		seen = true
		if !equal {
			i++
			if i >= len(args) {
				return "", errors.New("missing installed data directory")
			}
			value = args[i]
		}
		directory = value
	}
	if !filepath.IsAbs(directory) {
		return "", errors.New("installed data directory must be absolute")
	}
	want, err := filepath.EvalSymlinks(dataDirectory)
	if err != nil {
		return "", err
	}
	got, err := filepath.EvalSymlinks(directory)
	if err != nil || got != want {
		return "", errors.New("installed launchd data directory differs")
	}
	return executable, nil
}

// Installed is the installed service.
type Installed struct{}

func (Installed) job() launchdJob { return systemLaunchd().job(launchdServiceLabel) }

func (i Installed) Stop(ctx context.Context) error           { return i.job().stop(ctx) }
func (i Installed) Start(ctx context.Context) error          { return i.job().start(ctx) }
func (i Installed) MainPID(ctx context.Context) (int, error) { return i.job().pid(ctx) }

// UpdateSupported reports whether an update can restart the installed service.
func UpdateSupported(directory string) (bool, string) {
	return NewRecoveryMaintainer(directory).Supported()
}

func (m installedRecoveryMaintainer) Supported() (bool, string) {
	if os.Geteuid() != 0 {
		return false, "automatic maintenance requires the root-owned installed launchd system service"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	job := Installed{}.job()
	executable, err := job.installedExecutable(ctx, m.directory)
	if err != nil {
		return false, "installed launchd service configuration is unavailable or differs"
	}
	pid, err := job.pid(ctx)
	if err != nil {
		return false, "cannot inspect the installed yuhaiin service"
	}
	// launchd can only stop the process that it tracks. Another one would keep
	// the data directory locked and make the restarted service fail.
	if pid != os.Getpid() {
		return false, fmt.Sprintf("this yuhaiin process (pid %d) is not the one launchd manages (pid %d); stop the stray process and let launchd restart the service", os.Getpid(), pid)
	}
	self, err := os.Executable()
	if err != nil {
		return false, "the running executable is unavailable"
	}
	a, aErr := os.Stat(executable)
	b, bErr := os.Stat(self)
	if aErr != nil || bErr != nil || !os.SameFile(a, b) {
		return false, "the installed executable changed after the service started; restart the service"
	}
	return true, ""
}

func launch(ctx context.Context, directory, id string, timeout time.Duration, task task) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	return launchDarwinTask(ctx, directory, id, timeout, task, executable, systemLaunchd())
}

// launchDarwinTask hands an admitted operation to an independent launchd job,
// which a crash or a reboot starts again until the operation is settled.
func launchDarwinTask(ctx context.Context, directory, id string, timeout time.Duration, task task, executable string, settings launchdSettings) error {
	if !validTaskID(id) {
		return errors.New("invalid maintenance identifier")
	}
	directory, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return err
	}
	removeLegacyTasks(directory, settings)
	job := settings.job(launchdTaskPrefix + id)
	if _, err := os.Lstat(job.plist); !errors.Is(err, os.ErrNotExist) {
		return errors.New("launchd maintenance job already exists")
	}
	output := filepath.Join(directory, ".recovery-maintenance.log")
	if err := os.Remove(output); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	properties := map[string]any{
		"Label":             job.label,
		"ProgramArguments":  []string{executable, "launchd-maintenance-supervisor", directory, id, task.action, strconv.FormatInt(int64(timeout/time.Second), 10)},
		"RunAtLoad":         true,
		"KeepAlive":         map[string]bool{"SuccessfulExit": false},
		"ExitTimeOut":       30,
		"ThrottleInterval":  10,
		"ProcessType":       "Background",
		"Umask":             0o077,
		"StandardOutPath":   output,
		"StandardErrorPath": output,
	}
	if len(settings.environment) != 0 {
		properties["EnvironmentVariables"] = settings.environment
	}
	data, err := json.Marshal(properties)
	if err != nil {
		return err
	}
	convert := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", "-")
	convert.Stdin = bytes.NewReader(data)
	plist, err := convert.Output()
	if err != nil {
		return err
	}
	if err := atomicfile.WriteFile(job.plist, plist, 0o600); err != nil {
		return err
	}
	// A lost bootstrap response is ambiguous, so the job stays in place.
	_, err = launchctl(ctx, "bootstrap", job.domain, job.plist)
	return err
}

// removeLegacyTasks deletes the executable copies of earlier versions. A job
// that still has its property list may be running one of them.
func removeLegacyTasks(directory string, settings launchdSettings) {
	parent := filepath.Join(directory, ".recovery-launchd")
	entries, _ := os.ReadDir(parent)
	for _, entry := range entries {
		if _, err := os.Lstat(settings.job(launchdTaskPrefix + entry.Name()).plist); errors.Is(err, os.ErrNotExist) {
			_ = os.RemoveAll(filepath.Join(parent, entry.Name()))
		}
	}
	_ = os.Remove(parent)
}

// SuperviseLaunchd is the process of a job started by launch.
func SuperviseLaunchd(args []string) error { return superviseLaunchd(args, systemLaunchd()) }

func superviseLaunchd(args []string, settings launchdSettings) error {
	if len(args) != 4 || !filepath.IsAbs(args[0]) || !validTaskID(args[1]) {
		return errors.New("invalid launchd maintenance invocation")
	}
	directory, id := args[0], args[1]
	recovery := ""
	for _, task := range []task{captureTask, restoreTask, updateTask} {
		if task.action == args[2] {
			recovery = task.recovery
		}
	}
	seconds, err := strconv.Atoi(args[3])
	if err != nil || seconds < 1 || recovery == "" {
		return errors.New("invalid launchd maintenance action")
	}
	job := settings.job(launchdTaskPrefix + id)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	pid, err := job.pid(ctx)
	cancel()
	if err != nil || pid != os.Getpid() {
		return errors.New("supervisor is not the launchd job owner")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// The worker stays in this process group, which launchd kills as a whole.
	run := func(action string, timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, action, directory, id)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	}
	// The marker keeps a restarted job from repeating the action.
	marker := filepath.Join(directory, ".recovery-maintenance-"+id)
	file, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		err = errors.Join(file.Close(), run(args[2], time.Duration(seconds)*time.Second))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "maintenance was interrupted, recovering:", err)
		if err := run(recovery, 2*time.Minute); err != nil {
			return fmt.Errorf("maintenance recovery remains pending: %w", err)
		}
	}
	// Without its property list, a crash from here on cannot start the job again
	// after a reboot. Bootout ends this process.
	if err := os.Remove(job.plist); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = launchctl(ctx, "bootout", job.target())
	return err
}
