package maintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRenewalWaitsForIndependentPinnedVerification(t *testing.T) {
	source, target := binaries(t)
	directory, r, _, _ := deployment(t, source, target)
	if err := change(t.Context(), directory, r.ID, func(r *Record) error {
		r.Phase = "healthy"
		r.ReadyPID = os.Getpid()
		r.ReadyAt = time.Now()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	startup := &Startup{directory: directory, id: r.ID}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := startup.AwaitVerification(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("receipt was treated as independent acknowledgement", err)
	}
	done := make(chan error, 1)
	bounded, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	go func() { done <- startup.AwaitVerification(bounded) }()
	if err := SetPhase(t.Context(), directory, r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal("committed helper acknowledgement was not observed", err)
	}
	if err := change(t.Context(), directory, r.ID, func(r *Record) error { r.ReadyPID++; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := startup.AwaitVerification(t.Context()); err == nil {
		t.Fatal("foreign process acknowledged this startup")
	}
	if err := (&Startup{recovered: true}).AwaitVerification(t.Context()); err != nil {
		t.Fatal("explicit offline recovery waits for a nonexistent helper", err)
	}
}

// A failed update never started its target, so it must not keep the operator
// from running another executable. After the target ran, nothing may start
// before the recovery point is restored.
func TestStartupAfterUnsuccessfulUpdate(t *testing.T) {
	source, target := binaries(t)
	for _, tc := range []struct {
		phases []string
		starts bool
	}{
		{[]string{"failed"}, true},
		{[]string{"capturing", "backup_ready", "swapping", "failed"}, true},
		{[]string{"capturing", "backup_ready", "swapping", "starting", "manual_recovery"}, false},
	} {
		directory, r, _, _ := deployment(t, source, target)
		for _, phase := range tc.phases {
			if err := SetPhase(t.Context(), directory, r.ID, phase, "fixture"); err != nil {
				t.Fatal(err)
			}
		}
		other := filepath.Join(t.TempDir(), "yuhaiin")
		if err := os.WriteFile(other, []byte("installed by hand"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, executable := range []string{r.TargetPath, other} {
			startup, err := PrepareStartup(t.Context(), directory, executable, "", "")
			if startup != nil || (err == nil) != tc.starts {
				t.Fatal(tc.phases, err)
			}
			if err != nil && !strings.Contains(err.Error(), r.BackupJobID+".yhb") {
				t.Fatal("the refusal does not name the recovery point:", err)
			}
		}
	}
}
