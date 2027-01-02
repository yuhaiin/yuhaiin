//go:build linux || darwin

package servicehost

import (
	"context"
	"errors"
	"time"
	"uuid"

	backupapp "github.com/Asutorufa/yuhaiin/pkg/backup"
	"github.com/Asutorufa/yuhaiin/pkg/maintenancelock"
)

// Service controls the installed service for backups and restores, which must
// not touch it while an update is pending.
type Service struct {
	Installed
	Directory string
}

func (s Service) Stop(ctx context.Context) error {
	if err := maintenancelock.GuardUpdate(s.Directory); err != nil {
		return err
	}
	return s.Installed.Stop(ctx)
}

// task is work for a job of the service manager that outlives the service.
// The recovery action runs after a failed or interrupted action.
type task struct{ unit, action, recovery string }

var (
	captureTask = task{"yuhaiin-recovery-", "recovery-maintenance", "recovery-maintenance-restart"}
	restoreTask = task{"yuhaiin-restore-", "recovery-restore", "recovery-restore-restart"}
	updateTask  = task{"yuhaiin-protected-update-", "update-protected-helper", "update-protected-recover"}
)

// UpdateTimeout leaves room for a large recovery point.
const UpdateTimeout = 24*time.Hour + 5*time.Minute

func validTaskID(id string) bool {
	value, err := uuid.Parse(id)
	return err == nil && value != (uuid.UUID{}) && value.String() == id
}

// StartUpdate runs an admitted update.
func StartUpdate(ctx context.Context, directory, id string) error {
	return launch(ctx, directory, id, UpdateTimeout, updateTask)
}

type installedRecoveryMaintainer struct{ directory string }

func NewRecoveryMaintainer(directory string) backupapp.RecoveryMaintainer {
	return installedRecoveryMaintainer{directory}
}

func (m installedRecoveryMaintainer) StartRecovery(ctx context.Context, id string, timeout time.Duration) error {
	lock, err := maintenancelock.Acquire(m.directory)
	if err != nil {
		return err
	}
	defer lock.Close()
	return m.start(ctx, id, timeout, captureTask)
}

func (m installedRecoveryMaintainer) StartRestore(ctx context.Context, id string, timeout time.Duration) error {
	return m.start(ctx, id, timeout, restoreTask)
}

func (m installedRecoveryMaintainer) start(ctx context.Context, id string, timeout time.Duration, task task) error {
	if timeout < time.Minute || timeout > 24*time.Hour {
		return errors.New("invalid recovery maintenance timeout")
	}
	if err := maintenancelock.GuardUpdate(m.directory); err != nil {
		return err
	}
	return launch(ctx, m.directory, id, timeout+2*time.Minute, task)
}
