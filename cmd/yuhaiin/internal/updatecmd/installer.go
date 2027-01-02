//go:build linux || darwin || windows

package updatecmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/update"
	updatepkg "github.com/Asutorufa/yuhaiin/pkg/update"
	"github.com/Asutorufa/yuhaiin/pkg/update/compatibility"
)

// serviceUpdateInstaller replaces the executable of the installed service.
type serviceUpdateInstaller struct{ target, dataDir string }

func NewInstaller(dataDir string) updatepkg.Installer {
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	return &serviceUpdateInstaller{target: exe, dataDir: dataDir}
}

func (u *serviceUpdateInstaller) StagingDir() string { return filepath.Dir(u.target) }

func (u *serviceUpdateInstaller) InspectCompatibility(ctx context.Context, m compatibility.Manifest) (contract.CompatibilityStatus, error) {
	return m.Check(ctx, u.dataDir)
}

func (u *serviceUpdateInstaller) Supported() (bool, string) {
	info, err := os.Lstat(u.target)
	if err != nil {
		return false, fmt.Sprintf("current executable is unavailable: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, "automatic updates do not replace symbolic links"
	}
	probe, err := os.CreateTemp(filepath.Dir(u.target), ".yuhaiin-update-probe-*")
	if err != nil {
		return false, fmt.Sprintf("update directory is not writable: %v", err)
	}
	_ = probe.Close()
	if err := os.Remove(probe.Name()); err != nil {
		return false, fmt.Sprintf("update directory cleanup failed: %v", err)
	}
	return serviceSupported(u.dataDir)
}
