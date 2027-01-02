//go:build darwin

package servicehost

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"uuid"

	"filippo.io/age"
	backuparchive "github.com/Asutorufa/yuhaiin/pkg/backup/archive"
	"github.com/Asutorufa/yuhaiin/pkg/backup/recovery"
	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	backupstore "github.com/Asutorufa/yuhaiin/pkg/store/backup"
	"github.com/Asutorufa/yuhaiin/pkg/utils/lockfile"
)

// Only the test executable contains these child actions; production helpers have
// no environment-variable switches for bypassing installed-service admission.
func init() {
	root := os.Getenv("YUHAIIN_LAUNCHD_FIXTURE")
	if root == "" || len(os.Args) < 2 {
		return
	}
	settings := launchdSettings{domain: os.Getenv("YUHAIIN_LAUNCHD_DOMAIN"), plistDirectory: filepath.Join(root, "plists")}
	var err error
	switch os.Args[1] {
	case "launchd-maintenance-supervisor":
		err = superviseLaunchd(os.Args[2:], settings)
	case "recovery-maintenance":
		directory := os.Args[2]
		if captureFixture(directory) {
			err = recovery.Capture(context.Background(), directory, os.Args[3], captureFixtureService(settings, directory))
			break
		}
		f, e := os.OpenFile(filepath.Join(directory, "attempts"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			err = e
			break
		}
		_, err = f.WriteString("worker\n")
		f.Close()
		if err != nil {
			break
		}
		err = os.WriteFile(filepath.Join(directory, "worker.pid"), []byte(strconv.Itoa(os.Getpid())), 0600)
		if err != nil {
			break
		}
		scenario, _ := os.ReadFile(filepath.Join(directory, "scenario"))
		switch string(scenario) {
		case "crash":
			os.Exit(42)
		case "block":
			child := exec.Command(os.Args[0], "launchd-test-grandchild", directory)
			child.Stdout, child.Stderr = os.Stdout, os.Stderr
			if err = child.Start(); err != nil {
				break
			}
			for {
				time.Sleep(time.Hour)
			}
		}
	case "recovery-maintenance-restart":
		if captureFixture(os.Args[2]) {
			err = recovery.RestartService(context.Background(), os.Args[2], os.Args[3], captureFixtureService(settings, os.Args[2]))
			break
		}
		err = os.WriteFile(filepath.Join(os.Args[2], "recovered"), []byte("ok"), 0600)
	case "launchd-test-grandchild":
		if err = os.WriteFile(filepath.Join(os.Args[2], "grandchild.pid"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
			break
		}
		for {
			time.Sleep(time.Hour)
		}
	case "launchd-test-service":
		if captureFixture(os.Args[3]) {
			directory := os.Args[3]
			lease, e := lockfile.Acquire(filepath.Join(directory, ".configuration.lock"))
			if e != nil {
				err = e
				break
			}
			db, e := sqlite.Open(context.Background(), filepath.Join(directory, "state.db"))
			if e != nil {
				lease.Close()
				err = e
				break
			}
			// Keep the real SQLite and lifecycle owners live until launchd stops us.
			for {
				time.Sleep(time.Hour)
				runtime.KeepAlive(db)
				runtime.KeepAlive(lease)
			}
		}
		for {
			time.Sleep(time.Hour)
		}
	default:
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func captureFixture(directory string) bool {
	_, err := os.Stat(filepath.Join(directory, "capture-fixture"))
	return err == nil
}

type launchdCaptureService struct{ launchdJob }

func (s launchdCaptureService) Stop(ctx context.Context) error  { return s.stop(ctx) }
func (s launchdCaptureService) Start(ctx context.Context) error { return s.start(ctx) }

func captureFixtureService(settings launchdSettings, directory string) launchdCaptureService {
	return launchdCaptureService{settings.job(launchdServiceLabel + ".fixture." + filepath.Base(filepath.Dir(directory)))}
}

type launchdFixture struct {
	root, data, executable string
	settings               launchdSettings
}

func newLaunchdFixture(t *testing.T) launchdFixture {
	t.Helper()
	var root, domain string
	if os.Getenv("YUHAIIN_TEST_SYSTEM_LAUNCHD") == "1" {
		if os.Geteuid() != 0 {
			t.Fatal("system launchd fixture requires root")
		}
		var err error
		root, err = os.MkdirTemp("/private/var/root", "yuhaiin-launchd-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(root) })
		domain = "system"
	} else {
		var err error
		root, err = filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		domain = "gui/" + strconv.Itoa(os.Geteuid())
		if _, err := launchctl(t.Context(), "print", domain); err != nil {
			domain = "user/" + strconv.Itoa(os.Geteuid())
			if _, err := launchctl(t.Context(), "print", domain); err != nil {
				t.Skip("no isolated user launchd domain available")
			}
		}
	}
	f := launchdFixture{root: root, data: filepath.Join(root, "data with spaces & symbols"), executable: filepath.Join(root, "source-helper")}
	for _, dir := range []string{f.data, filepath.Join(root, "plists")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := os.OpenFile(f.executable, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(output, input)
	closeErr := output.Close()
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	f.settings = launchdSettings{domain: domain, plistDirectory: filepath.Join(root, "plists"), environment: map[string]string{"YUHAIIN_LAUNCHD_FIXTURE": root, "YUHAIIN_LAUNCHD_DOMAIN": domain}}
	return f
}
func waitLaunchd(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(50 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting for isolated launchd fixture")
}
func (f launchdFixture) launch(t *testing.T, id string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = launchctl(ctx, "bootout", f.settings.job(launchdTaskPrefix+id).target())
	})
	if err := launchDarwinTask(t.Context(), f.data, id, time.Minute, captureTask, f.executable, f.settings); err != nil {
		t.Fatal(err)
	}
}
func filePID(path string) int {
	b, _ := os.ReadFile(path)
	pid, _ := strconv.Atoi(string(b))
	return pid
}

func TestLaunchdMaintenanceSurvivesWorkerAndSupervisorFailure(t *testing.T) {
	for _, scenario := range []string{"success", "crash", "supervisor_kill"} {
		t.Run(scenario, func(t *testing.T) {
			f := newLaunchdFixture(t)
			id := uuid.New().String()
			workerScenario := scenario
			if scenario == "supervisor_kill" {
				workerScenario = "block"
			}
			if err := os.WriteFile(filepath.Join(f.data, "scenario"), []byte(workerScenario), 0600); err != nil {
				t.Fatal(err)
			}
			f.launch(t, id)
			job := f.settings.job(launchdTaskPrefix + id)
			if scenario == "supervisor_kill" {
				waitLaunchd(t, func() bool { return filePID(filepath.Join(f.data, "grandchild.pid")) > 0 })
				child := filePID(filepath.Join(f.data, "worker.pid"))
				grandchild := filePID(filepath.Join(f.data, "grandchild.pid"))
				pid, err := job.pid(t.Context())
				if err != nil || pid < 1 {
					t.Fatal(pid, err)
				}
				if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
					t.Fatal(err)
				}
				waitLaunchd(t, func() bool {
					return syscall.Kill(child, 0) == syscall.ESRCH && syscall.Kill(grandchild, 0) == syscall.ESRCH
				})
			}
			waitLaunchd(t, func() bool {
				_, err := job.pid(t.Context())
				return errors.Is(err, errLaunchdJobMissing)
			})
			attempts, err := os.ReadFile(filepath.Join(f.data, "attempts"))
			if err != nil || string(attempts) != "worker\n" {
				t.Fatalf("worker replayed: %q %v", attempts, err)
			}
			if scenario != "success" {
				if data, err := os.ReadFile(filepath.Join(f.data, "recovered")); err != nil || string(data) != "ok" {
					t.Fatal("independent recovery did not complete", err)
				}
			}
			for _, path := range []string{job.plist, filepath.Join(f.data, ".recovery-maintenance-"+id)} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("completed job was not retired", path, err)
				}
			}
		})
	}
}

// launchd restarts a job that could not unload itself. The restarted job must
// not run the settled operation again.
func TestLaunchdMaintenanceIsNotRepeatedAfterAFailedBootout(t *testing.T) {
	root := t.TempDir()
	settings := launchdSettings{domain: "fixture", plistDirectory: filepath.Join(root, "plists")}
	data := filepath.Join(root, "data")
	for _, directory := range []string{data, settings.plistDirectory} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	// The supervisor starts this executable, which records its runs.
	t.Setenv("YUHAIIN_LAUNCHD_FIXTURE", root)
	t.Setenv("YUHAIIN_LAUNCHD_DOMAIN", settings.domain)
	id := uuid.New().String()
	job := settings.job(launchdTaskPrefix + id)
	if err := os.WriteFile(job.plist, nil, 0600); err != nil {
		t.Fatal(err)
	}
	unavailable := errors.New("bootout failed")
	old := launchctl
	t.Cleanup(func() { launchctl = old })
	launchctl = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "print" {
			return fmt.Appendf(nil, "\tpid = %d\n", os.Getpid()), nil
		}
		return nil, unavailable
	}
	supervise := func() error {
		return superviseLaunchd([]string{data, id, captureTask.action, "30"}, settings)
	}
	for range 2 {
		if err := supervise(); !errors.Is(err, unavailable) {
			t.Fatal("a failed bootout was not reported, so nothing would repeat it", err)
		}
	}
	unavailable = nil
	if err := supervise(); err != nil {
		t.Fatal(err)
	}
	if attempts, err := os.ReadFile(filepath.Join(data, "attempts")); err != nil || string(attempts) != "worker\n" {
		t.Fatalf("the operation did not run exactly once: %q %v", attempts, err)
	}
	for _, path := range []string{job.plist, filepath.Join(data, ".recovery-maintenance-"+id), filepath.Join(data, "recovered")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected file", path, err)
		}
	}
}

func (f launchdFixture) installService(t *testing.T, s launchdJob) {
	t.Helper()
	properties := map[string]any{"Label": s.label, "ProgramArguments": []string{f.executable, "launchd-test-service", "-path", f.data}, "RunAtLoad": true, "KeepAlive": true, "EnvironmentVariables": f.settings.environment}
	raw, _ := json.Marshal(properties)
	convert := exec.CommandContext(t.Context(), "/usr/bin/plutil", "-convert", "xml1", "-o", "-", "-")
	convert.Stdin = bytes.NewReader(raw)
	xml, err := convert.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.plist, xml, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = launchctl(ctx, "bootout", s.target())
	})
}

func TestLaunchdInstalledServiceStopStartAndConfiguration(t *testing.T) {
	f := newLaunchdFixture(t)
	label := "com.asutorufa.yuhaiin.fixture." + uuid.New().String()
	s := f.settings.job(label)
	f.installService(t, s)
	if _, err := s.installedExecutable(t.Context(), f.data); err != nil {
		t.Fatal(err)
	}
	if err := s.start(t.Context()); err != nil {
		t.Fatal(err)
	}
	var pid int
	waitLaunchd(t, func() bool { pid, _ = s.pid(t.Context()); return pid > 0 })
	if err := s.start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after, _ := s.pid(t.Context()); after != pid {
		t.Fatal("idempotent start restarted a live service")
	}
	if err := s.stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.stop(t.Context()); err != nil {
		t.Fatal("stopping an unloaded service was not idempotent", err)
	}
	if syscall.Kill(pid, 0) != syscall.ESRCH {
		t.Fatal("stop did not wait for process exit")
	}
	if _, err := s.installedExecutable(t.Context(), t.TempDir()); err == nil {
		t.Fatal("different deployment directory admitted")
	}
}

func TestLaunchdUnprivilegedAdmission(t *testing.T) {
	f := newLaunchdFixture(t)
	if err := launchDarwinTask(t.Context(), f.data, "../escape", time.Minute, captureTask, f.executable, f.settings); err == nil {
		t.Fatal("invalid job identity admitted")
	}
	if os.Geteuid() != 0 {
		if ok, reason := NewRecoveryMaintainer(f.data).Supported(); ok || !strings.Contains(reason, "root-owned") {
			t.Fatal("uninstalled user process admitted", reason)
		}
	}
}

// Earlier versions kept a copy of the executable for each job.
func TestLaunchdRemovesRetiredHelperCopies(t *testing.T) {
	f := launchdFixture{data: t.TempDir(), settings: launchdSettings{plistDirectory: t.TempDir()}}
	running, retired := uuid.New().String(), uuid.New().String()
	for _, id := range []string{running, retired} {
		if err := os.MkdirAll(filepath.Join(f.data, ".recovery-launchd", id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(f.settings.job(launchdTaskPrefix+running).plist, nil, 0600); err != nil {
		t.Fatal(err)
	}
	removeLegacyTasks(f.data, f.settings)
	entries, err := os.ReadDir(filepath.Join(f.data, ".recovery-launchd"))
	if err != nil || len(entries) != 1 || entries[0].Name() != running {
		t.Fatal("wrong helper copies were removed", entries, err)
	}
}

func TestLaunchdManagedCaptureRestartsService(t *testing.T) {
	f := newLaunchdFixture(t)
	if err := os.WriteFile(filepath.Join(f.data, "capture-fixture"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.data, "state.db")
	db, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := backupstore.New(db.DB())
	if err := store.RecordRecoveryRuntime(ctx, contractrecovery.Runtime{ManagementTLS: "disabled", WorkingDirectory: f.data}); err != nil {
		t.Fatal(err)
	}
	id := uuid.New().String()
	job := backupstore.RecoveryJob{
		ID: id, State: "queued", Target: "local", CreatedAt: time.Now().UTC(),
		Policy: contractrecovery.Policy{Recipient: key.Recipient().String(), Target: "local", AllowMaintenance: true},
	}
	if err := store.EnqueueRecovery(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	service := captureFixtureService(f.settings, f.data)
	f.installService(t, service.launchdJob)
	if err := service.Start(ctx); err != nil {
		t.Fatal(err)
	}
	oldPID, err := service.pid(ctx)
	if err != nil || oldPID <= 0 {
		t.Fatal(oldPID, err)
	}
	// Confirm the service acquired its lifecycle lock before starting capture.
	waitLaunchd(t, func() bool {
		lock, err := lockfile.Acquire(filepath.Join(f.data, ".configuration.lock"))
		if lock != nil {
			_ = lock.Close()
		}
		return errors.Is(err, syscall.EWOULDBLOCK)
	})
	f.launch(t, id)
	waitLaunchd(t, func() bool {
		_, err := f.settings.job(launchdTaskPrefix + id).pid(ctx)
		return errors.Is(err, errLaunchdJobMissing)
	})
	pid, err := service.pid(ctx)
	if err != nil || pid <= 0 || pid == oldPID {
		t.Fatal("service did not restart", oldPID, pid, err)
	}
	input, err := os.Open(filepath.Join(f.data, ".recovery-archives", id+".yhb"))
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	prepared, err := backuparchive.Prepare(ctx, input, t.TempDir(), backuparchive.Decryption{Identity: key.String()})
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if !prepared.Manifest.CompleteInventory {
		t.Fatal("managed backup lacked deployment inventory")
	}
}
