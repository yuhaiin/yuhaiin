package update

import (
	"context"
	"errors"
	"os"
	"runtime"
	"time"
	"uuid"

	buildversion "github.com/Asutorufa/yuhaiin/internal/version"
	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/update"
	"github.com/Asutorufa/yuhaiin/pkg/maintenancelock"
	"github.com/Asutorufa/yuhaiin/pkg/update/compatibility"
	"github.com/Asutorufa/yuhaiin/pkg/update/maintenance"
)

var errProtectedHandoffUncertain = errors.New("protected update handoff is uncertain; inspect durable status before retrying")

type RecoveryPoints interface {
	UpdateRecoveryReadiness(context.Context) (contract.RecoveryReadiness, error)
	QueueUpdateRecovery(context.Context) (contractrecovery.Backup, error)
	CancelUpdateRecovery(context.Context, string) error
}

// SupervisedInstaller replaces the executable with an independent helper, which
// follows the update journal until the new version proved that it works.
type SupervisedInstaller interface {
	Installer
	// RecoveryPointSupported reports whether the helper can back up first.
	RecoveryPointSupported() (bool, string)
	DataDirectory() string
	ActiveExecutable() string
	StartSupervised(ctx context.Context, operationID string) error
}

func (s *Service) recoveryReadiness(ctx context.Context) (*contract.RecoveryReadiness, error) {
	if s.recovery == nil {
		return nil, nil
	}
	ready, err := s.recovery.UpdateRecoveryReadiness(ctx)
	if err != nil {
		return &ready, err
	}
	ready.Supported = false
	if host, ok := s.installer.(SupervisedInstaller); ok {
		ready.Supported, _ = host.RecoveryPointSupported()
	}
	if !ready.Supported && ready.Enabled {
		ready.Ready = false
		ready.Reason = "installed_host_unsupported"
	}
	return &ready, nil
}

// validateUpdate refuses targets that could not be undone. Whether an update
// without a recovery point is wanted is up to the client.
func (s *Service) validateUpdate(ctx context.Context, status contract.CompatibilityStatus, operationID string) error {
	if operationID != "" {
		parsed, err := uuid.Parse(operationID)
		if err != nil || parsed.String() != operationID || parsed == (uuid.UUID{}) {
			return errors.New("invalid update operation ID")
		}
	}
	if status.State != "compatible" && status.State != "migration_required" {
		return errors.New("target database schema is incompatible")
	}
	ready, err := s.recoveryReadiness(ctx)
	if err != nil {
		return err
	}
	if ready != nil && !ready.Ready {
		return errors.New("configure a supported encrypted recovery point before updating")
	}
	if status.State == "migration_required" && (ready == nil || !ready.Enabled) {
		return errors.New("database migrations require recovery protection")
	}
	return nil
}

func (s *Service) installPrepared(ctx context.Context, stage string, m compatibility.Manifest, id string) error {
	ready, err := s.recoveryReadiness(ctx)
	if err != nil {
		return err
	}
	protect := ready != nil && ready.Enabled
	if protect && !ready.Ready {
		return errors.New("update recovery settings changed before handoff")
	}
	host, ok := s.installer.(SupervisedInstaller)
	if !ok {
		direct, ok := s.installer.(DirectInstaller)
		if !ok || protect {
			return errors.New("installed host cannot supervise protected updates")
		}
		return direct.Start(ctx, stage)
	}
	if m.UpdateGuard < 1 {
		return errors.New("target does not declare protected update startup receipts")
	}
	directory := host.DataDirectory()
	owner, err := maintenancelock.Acquire(directory)
	if err != nil {
		return err
	}
	defer owner.Close()
	// The ordinary backup registry excludes simultaneous captures and Web restore
	// admission. The private update journal also serializes independent helpers.
	var point contractrecovery.Backup
	if protect {
		point, err = s.recovery.QueueUpdateRecovery(ctx)
		if err != nil {
			return err
		}
	}
	admitted := false
	defer func() {
		if !admitted && point.ID != "" {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = s.recovery.CancelUpdateRecovery(cleanup, point.ID)
		}
	}()
	architecture := buildversion.ReleaseArch
	if architecture == "" {
		architecture = runtime.GOARCH
	}
	source, err := compatibility.Describe(ctx, host.ActiveExecutable(), runtime.GOOS, architecture)
	if err != nil {
		return err
	}
	// Only a manifest of the actual running image can authorize later restoration.
	self, err := os.Executable()
	if err != nil {
		return err
	}
	a, err := os.Stat(self)
	if err != nil {
		return err
	}
	b, err := os.Stat(host.ActiveExecutable())
	if err != nil || !os.SameFile(a, b) {
		return errors.New("update source is not the running service executable")
	}
	if id == "" {
		id = uuid.New().String()
	}
	r := maintenance.Record{ID: id, Source: source, Target: m, TargetPath: host.ActiveExecutable(), StagedPath: stage, BackupJobID: point.ID, AllowNoPoint: !protect, SourceVersion: s.current, SourceCommit: s.currentCommit}
	if err := maintenance.Begin(ctx, directory, r); err != nil {
		return err
	}
	admitted = true
	if err := host.StartSupervised(ctx, id); err != nil {
		// Launch responses can be lost after the service manager admits the helper.
		// Preserve the durable operation, staging and point; never replay automatically.
		return errProtectedHandoffUncertain
	}
	return nil
}

// Cancel accepts only an unclaimed prepared handoff under the maintenance lease.
// A queued helper which starts later observes the terminal journal and cannot stop
// the service. No running capture, swap or startup can be cancelled this way.
func (s *Service) Cancel(ctx context.Context, id string) error {
	host, ok := s.installer.(SupervisedInstaller)
	if !ok {
		return errors.New("protected update cancellation is unavailable")
	}
	owner, err := maintenancelock.Acquire(host.DataDirectory())
	if err != nil {
		return err
	}
	defer owner.Close()
	r, err := maintenance.Read(host.DataDirectory())
	if err != nil {
		return err
	}
	if r == nil || r.ID != id || (r.Phase != "prepared" && (r.Phase != "failed" || r.ErrorCode != "cancelled_before_maintenance")) {
		return errors.New("only an unclaimed prepared update may be cancelled")
	}
	observed, err := compatibility.Describe(ctx, host.ActiveExecutable(), r.Source.Platform, r.Source.Architecture)
	if err != nil || observed.SHA256 != r.SourceSHA256 {
		return errors.New("source executable changed; inspect offline update status")
	}
	if err := maintenance.SetPhase(ctx, host.DataDirectory(), id, "failed", "cancelled_before_maintenance"); err != nil {
		return err
	}
	if r.BackupJobID != "" && s.recovery != nil {
		if err := s.recovery.CancelUpdateRecovery(ctx, r.BackupJobID); err != nil {
			return err
		}
	}
	return errors.Join(removeIfPresent(r.StagedPath), removeIfPresent(r.StagedPath+compatibility.Suffix))
}
func removeIfPresent(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
