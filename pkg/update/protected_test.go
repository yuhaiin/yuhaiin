package update

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"uuid"

	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/update"
	"github.com/Asutorufa/yuhaiin/pkg/update/compatibility"
	"github.com/Asutorufa/yuhaiin/pkg/update/maintenance"
	"github.com/Asutorufa/yuhaiin/pkg/utils/lockfile"
)

type protectionFixture struct {
	directory, executable string
	readiness             contract.RecoveryReadiness
	launchError           error
}

func (h *protectionFixture) Supported() (bool, string)                     { return true, "" }
func (h *protectionFixture) RecoveryPointSupported() (bool, string)        { return true, "" }
func (h *protectionFixture) DataDirectory() string                         { return h.directory }
func (h *protectionFixture) ActiveExecutable() string                      { return h.executable }
func (h *protectionFixture) StartSupervised(context.Context, string) error { return h.launchError }
func (h *protectionFixture) UpdateRecoveryReadiness(context.Context) (contract.RecoveryReadiness, error) {
	return h.readiness, nil
}
func (h *protectionFixture) QueueUpdateRecovery(context.Context) (contractrecovery.Backup, error) {
	return contractrecovery.Backup{}, errors.New("unprotected fixture must not enqueue")
}
func (h *protectionFixture) CancelUpdateRecovery(context.Context, string) error { return nil }

func TestProtectedHandoffRetainsAmbiguousAdmissionAndOnlyCancelsBeforeClaim(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no installed protected update host on this platform")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h := &protectionFixture{directory: t.TempDir(), executable: self, readiness: contract.RecoveryReadiness{Enabled: false, Supported: true, Ready: true}, launchError: errors.New("lost launch response")}
	s := NewService(Options{Installer: h, Recovery: h})
	source, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	stage, err := os.CreateTemp(filepath.Dir(self), "yuhaiin-update-fixture-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(stage.Name())
	if _, err := io.Copy(stage, source); err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := compatibility.Describe(t.Context(), stage.Name(), runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New().String()
	legacy := m
	legacy.UpdateGuard = 0
	if err := s.installPrepared(t.Context(), stage.Name(), legacy, id); err == nil {
		t.Fatal("old target without startup receipts admitted")
	}
	if err := s.installPrepared(t.Context(), stage.Name(), m, id); !errors.Is(err, errProtectedHandoffUncertain) {
		t.Fatal("lost acknowledgement was treated as a rejected update", err)
	}
	if _, err := os.Stat(stage.Name()); err != nil {
		t.Fatal("ambiguous handoff deleted live staging", err)
	}
	record, err := maintenance.Read(h.directory)
	if err != nil || record.ID != id || record.Phase != "prepared" {
		t.Fatal("admission lost", err)
	}
	if err := s.guardPendingOperation(); err == nil {
		t.Fatal("pending handoff permitted another update")
	}
	lease, err := lockfile.Acquire(filepath.Join(h.directory, ".recovery-maintenance.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Cancel(t.Context(), id); err == nil {
		t.Fatal("claimed maintenance was cancelled")
	}
	_ = lease.Close()
	if err := s.Cancel(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := s.Cancel(t.Context(), id); err != nil {
		t.Fatal("cancellation cleanup is not retryable", err)
	}
	if _, err := os.Stat(stage.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancelled staging remains", err)
	}
	if err := s.guardPendingOperation(); err != nil {
		t.Fatal("cancelled admission retained an indefinite block", err)
	}
	// A newer download error must not be hidden by an older terminal journal.
	s.status = contract.Status{Stage: "error", Error: "new download failed"}
	s.statusStartedAt = time.Now().UTC().Add(time.Second)
	status := s.Status(t.Context())
	if status.Error != "new download failed" || status.Operation != nil {
		t.Fatal("stale journal hid new failure", status)
	}
}

func TestUpdateRequiresProtectionForMigrations(t *testing.T) {
	h := &protectionFixture{}
	s := NewService(Options{Installer: h, Recovery: h})
	for _, tc := range []struct {
		state          string
		enabled, ready bool
		want           bool
	}{
		{"compatible", true, true, true},
		{"migration_required", true, true, true},
		{"incompatible", true, true, false},
		{"unknown", true, true, false},
		{"compatible", true, false, false},
		{"compatible", false, true, true},
		{"migration_required", false, true, false},
	} {
		h.readiness = contract.RecoveryReadiness{Enabled: tc.enabled, Ready: tc.ready}
		if err := s.validateUpdate(t.Context(), contract.CompatibilityStatus{State: tc.state}, ""); (err == nil) != tc.want {
			t.Error(tc, err)
		}
	}
	h.readiness = contract.RecoveryReadiness{Ready: true}
	if err := s.validateUpdate(t.Context(), contract.CompatibilityStatus{State: "compatible"}, "not-an-operation"); err == nil {
		t.Fatal("malformed operation ID accepted")
	}
}
