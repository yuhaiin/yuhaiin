//go:build linux || darwin

package servicehost

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

// useFakeLaunchd simulates the PIDs that successive "launchctl print" calls
// report; the last one repeats and -1 is a job that is not loaded.
func useFakeLaunchd(t *testing.T, pids ...int) *[]string {
	t.Helper()
	var commands []string
	old := launchctl
	t.Cleanup(func() { launchctl = old })
	launchctl = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] != "print" {
			commands = append(commands, strings.Join(args, " "))
			return nil, nil
		}
		pid := pids[0]
		if len(pids) > 1 {
			pids = pids[1:]
		}
		switch pid {
		case -1:
			return nil, errLaunchdJobMissing
		case 0:
			return []byte("system/fixture = {\n\tstate = not running\n}\n"), nil
		}
		return fmt.Appendf(nil, "system/fixture = {\n\tstate = running\n\tpid = %d\n}\n", pid), nil
	}
	return &commands
}

func TestLaunchdJob(t *testing.T) {
	const missingPID = 1 << 30 // above every pid_max, so the process is gone
	job := launchdJob{domain: "system", label: "fixture", plist: "/fixture.plist"}
	for _, tc := range []struct {
		name string
		run  func(context.Context) error
		pids []int
		want []string
		fail bool
	}{
		{"keeps the running instance", job.start, []int{4242}, nil, false},
		{"kickstarts a loaded job without killing", job.start, []int{0, 0, 0, 77}, []string{"kickstart system/fixture"}, false},
		{"bootstraps a missing job", job.start, []int{-1, 0, 77}, []string{"bootstrap system /fixture.plist"}, false},
		{"reports a start timeout", job.start, []int{0}, []string{"kickstart system/fixture"}, true},
		{"stops", job.stop, []int{missingPID, missingPID, -1}, []string{"bootout system/fixture"}, false},
		{"stops a loaded job without a process", job.stop, []int{0, 0, -1}, []string{"bootout system/fixture"}, false},
		{"stops a missing job", job.stop, []int{-1}, nil, false},
		{"waits for a process that starts while it stops", job.stop, []int{0, missingPID, missingPID, -1}, []string{"bootout system/fixture"}, false},
		{"reports a job that stays", job.stop, []int{0}, []string{"bootout system/fixture"}, true},
		{"reports a process that stays", job.stop, []int{1, -1}, []string{"bootout system/fixture"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				commands := useFakeLaunchd(t, tc.pids...)
				if err := tc.run(t.Context()); (err != nil) != tc.fail {
					t.Fatal(err)
				}
				if !slices.Equal(*commands, tc.want) {
					t.Fatalf("commands = %q, want %q", *commands, tc.want)
				}
			})
		})
	}
}
