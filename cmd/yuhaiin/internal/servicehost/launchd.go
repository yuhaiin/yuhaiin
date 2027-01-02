//go:build linux || darwin

package servicehost

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var errLaunchdJobMissing = errors.New("launchd job is not loaded")

// launchctl is replaced by tests to simulate launchd.
var launchctl = func(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "/bin/launchctl", args...).CombinedOutput()
	if err != nil {
		// launchctl documents 113 as "Could not find specified service".
		if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 113 {
			return nil, errLaunchdJobMissing
		}
		return nil, fmt.Errorf("launchctl %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// launchdJob is a launchd job and the property list that loads it.
type launchdJob struct{ domain, label, plist string }

func (j launchdJob) target() string { return j.domain + "/" + j.label }

// pid returns 0 while a loaded job has no running process.
func (j launchdJob) pid(ctx context.Context) (int, error) {
	out, err := launchctl(ctx, "print", j.target())
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "pid = "); ok {
			pid, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil || pid < 1 {
				return 0, errors.New("invalid launchd service PID")
			}
			return pid, nil
		}
	}
	return 0, nil
}

// stop unloads the job and waits for its process, so that it holds no database
// afterwards.
func (j launchdJob) stop(ctx context.Context) error {
	pid, err := j.pid(ctx)
	if errors.Is(err, errLaunchdJobMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := launchctl(ctx, "bootout", j.target()); err != nil && !errors.Is(err, errLaunchdJobMissing) {
		return err
	}
	return poll(ctx, "the launchd service process did not stop", func(ctx context.Context) (bool, error) {
		// A process that started after the first look is only known to launchd,
		// which keeps the job until that process is gone.
		if _, err := j.pid(ctx); !errors.Is(err, errLaunchdJobMissing) {
			return false, err
		}
		if pid == 0 {
			return true, nil
		}
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return true, nil
		}
		if errors.Is(err, syscall.EPERM) {
			err = nil
		}
		return false, err
	})
}

// start never replaces a running process. Bootstrap already launches a RunAtLoad
// job; killing that instance with "kickstart -k" can leave it alive, untracked
// and holding the data directory lock.
func (j launchdJob) start(ctx context.Context) error {
	pid, err := j.pid(ctx)
	switch {
	case errors.Is(err, errLaunchdJobMissing):
		_, err = launchctl(ctx, "bootstrap", j.domain, j.plist)
	case err == nil && pid == 0:
		_, err = launchctl(ctx, "kickstart", j.target())
	}
	if err != nil {
		return err
	}
	return poll(ctx, "the launchd service process did not start", func(ctx context.Context) (bool, error) {
		pid, err := j.pid(ctx)
		return pid > 0, err
	})
}

func poll(ctx context.Context, failure string, done func(context.Context) (bool, error)) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		ok, err := done(ctx)
		if ctx.Err() != nil {
			return errors.New(failure)
		}
		if ok || err != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
}
