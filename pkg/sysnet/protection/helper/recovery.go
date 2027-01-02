package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/sysnet/protection"
	"github.com/Asutorufa/yuhaiin/pkg/sysnet/protection/pf"
)

// Recovery removes Network Protection without the service, the Yuhaiin core
// or its configuration. It only touches Yuhaiin's own state file, its
// protection anchor and its own PF reference; the packet filter itself, the
// main ruleset and other programs' anchors and references are left alone.
type Recovery struct {
	StateFile string
	Engine    *pf.Engine
	// StopService stops the protection service and keeps launchd from
	// starting it again, so it cannot apply the rules again.
	StopService func(context.Context) error
	BootID      func() string
	Euid        func() int
}

// NewRecovery returns the recovery for this system.
func NewRecovery() Recovery {
	return Recovery{StateFile: StateFile, Engine: pf.NewEngine(StateDir), StopService: StopDaemon, BootID: BootID, Euid: os.Geteuid}
}

// Run performs the recovery in a fixed order: the disabled state is saved
// (and synced) before any rule is removed, so neither the service nor a
// restart can apply protection again; then the service is stopped, the
// rules removed, Yuhaiin's reference released, and both the rules and the
// saved state are checked again.
func (rc Recovery) Run(ctx context.Context) protection.RecoveryReport {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var report protection.RecoveryReport
	ok := true
	if rc.Euid() != 0 {
		report.Add("administrator rights", protection.ErrNotRoot, "")
		return report
	}
	report.Add("administrator rights", nil, "running as root")

	state, exists, loadErr := protection.LoadState(rc.StateFile)
	in := rc.Engine.Inspect(ctx)
	loaded := pf.LoadedID(in.Rules) != "" || (in.RulesKnown && len(in.Rules) > 0)
	if !exists && !loaded && !in.Conf.Managed {
		report.Add("Yuhaiin protection present", nil, "no saved state and no protection rules; nothing to remove")
		report.Success = true
		return report
	}
	report.Add("Yuhaiin protection present", nil, fmt.Sprintf("saved state: %v, rules loaded: %v", exists, loaded))

	if errors.Is(loadErr, protection.ErrCorrupt) {
		protection.Quarantine(rc.StateFile)
		state = protection.State{}
	} else if loadErr != nil {
		state = protection.State{}
	}
	next := state
	next.Enabled, next.ChangedBy, next.UpdatedAt = false, "recovery", time.Now().Unix()
	if err := protection.SaveState(rc.StateFile, next); !report.Add("save disabled state", err, "protection will not be restored at the next startup") {
		ok = false
	}

	if rc.StopService != nil {
		if !report.Add("stop protection service", rc.StopService(ctx), "it stays stopped, also after a restart, until the kill switch is enabled again") {
			ok = false
		}
	}

	if !report.Add("remove protection rules", rc.Engine.Flush(ctx), "only the "+rc.Engine.Anchor+" anchor was flushed") {
		ok = false
	}

	if state.Token != "" && rc.BootID != nil && state.TokenBoot == rc.BootID() {
		err := rc.Engine.Release(ctx, state.Token)
		report.Add("release Yuhaiin's packet filter reference", err, "other programs' references are kept")
		// A failed release only means the reference was already gone.
	} else {
		report.Skip("release Yuhaiin's packet filter reference", "Yuhaiin holds no reference in this boot session")
	}
	if next.Token != "" {
		next.Token, next.TokenBoot = "", ""
		if err := protection.SaveState(rc.StateFile, next); err != nil {
			report.Add("save disabled state", err, "")
			ok = false
		}
	}

	after := rc.Engine.Inspect(ctx)
	var verifyErr error
	switch {
	case !after.RulesKnown:
		verifyErr = errors.Join(append([]error{errors.New("cannot read the protection anchor")}, after.Errors...)...)
	case len(after.Rules) != 0:
		verifyErr = fmt.Errorf("%d protection rules are still loaded", len(after.Rules))
	}
	if !report.Add("verify protection rules removed", verifyErr, "") {
		ok = false
	}
	ok = report.VerifyDisabled(rc.StateFile) && ok
	report.Success = ok
	return report
}
