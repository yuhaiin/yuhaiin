//go:build linux || darwin

package updatecmd

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/Asutorufa/yuhaiin/cmd/yuhaiin/internal/servicehost"
	"github.com/Asutorufa/yuhaiin/cmd/yuhaiin/internal/startuphealth"
	updatepkg "github.com/Asutorufa/yuhaiin/pkg/update"
	"github.com/Asutorufa/yuhaiin/pkg/update/maintenance"
)

var _ updatepkg.SupervisedInstaller = (*serviceUpdateInstaller)(nil)

// serviceSupported reports whether an independent job can stop and restart the
// service, which an update needs with and without a full backup.
func serviceSupported(dataDir string) (bool, string) {
	return servicehost.NewRecoveryMaintainer(dataDir).Supported()
}

func (u *serviceUpdateInstaller) RecoveryPointSupported() (bool, string) {
	return serviceSupported(u.dataDir)
}
func (u *serviceUpdateInstaller) DataDirectory() string    { return u.dataDir }
func (u *serviceUpdateInstaller) ActiveExecutable() string { return u.target }
func (u *serviceUpdateInstaller) StartSupervised(ctx context.Context, id string) error {
	return servicehost.StartUpdate(ctx, u.dataDir, id)
}

// Install was the helper of updates without a journal. Only the version that
// launches a helper runs it, so no released version can call this one.
func Install([]string) error {
	return errors.New("update-helper is only available on Windows")
}

// ProtectedInstall runs an admitted update, and RecoverProtected settles one
// whose helper failed. Released versions call both by their command names.
func ProtectedInstall(args []string) error {
	return runUpdate(args, servicehost.UpdateTimeout, maintenance.Run)
}

func RecoverProtected(args []string) error {
	return runUpdate(args, 2*time.Minute, maintenance.Recover)
}

func runUpdate(args []string, timeout time.Duration, run func(context.Context, string, string, maintenance.Host) error) error {
	if len(args) != 2 {
		return errors.New("update helper requires directory and operation ID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return run(ctx, args[0], args[1], updateHost{directory: args[0]})
}

type updateHost struct {
	servicehost.Installed
	directory string
}

func (h updateHost) Preserve(ctx context.Context, r maintenance.Record) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return updatepkg.SaveHistory(h.directory, r.TargetPath, r.SourceVersion, r.SourceCommit)
}

func (h updateHost) Prune(ctx context.Context, r maintenance.Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return updatepkg.PruneHistory(h.directory, r.TargetPath)
}

// ConfirmReady probes only the target's exact local listener with its public leaf
// pinned, then checks that the installed PID and listener survive a quiet period.
func (h updateHost) ConfirmReady(ctx context.Context, r maintenance.Record) error {
	address, err := netip.ParseAddrPort(r.ReadyAddress)
	if err != nil || r.ReadyAddress == "" {
		return errors.New("update readiness listener is unavailable")
	}
	var certificate *tls.Certificate
	if len(r.ReadyCertificate) > 0 {
		certificate = &tls.Certificate{Certificate: [][]byte{r.ReadyCertificate}}
	}
	if err := startuphealth.CheckListener(ctx, net.TCPAddrFromAddrPort(address), certificate); err != nil {
		return err
	}
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	pid, err := h.MainPID(ctx)
	if err != nil || pid != r.ReadyPID {
		return errors.New("update readiness process changed")
	}
	return startuphealth.CheckListener(ctx, net.TCPAddrFromAddrPort(address), certificate)
}
