package protection

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrNotRoot is returned when recovery runs without administrator rights.
var ErrNotRoot = errors.New("emergency recovery needs administrator rights; run it with sudo")

// RecoveryStep is one step of an emergency recovery and its outcome.
type RecoveryStep struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Skipped bool   `json:"skipped,omitzero"`
	Detail  string `json:"detail,omitzero"`
}

// RecoveryReport lists every step. Success is set only when the operating
// system state was verified: no protection rules loaded and protection
// saved as disabled for the next start.
type RecoveryReport struct {
	Steps   []RecoveryStep `json:"steps"`
	Success bool           `json:"success"`
}

// Add records a step, with detail when it succeeded, and returns whether it did.
func (r *RecoveryReport) Add(name string, err error, detail string) bool {
	step := RecoveryStep{Name: name, OK: err == nil, Detail: detail}
	if err != nil {
		step.Detail = err.Error()
	}
	r.Steps = append(r.Steps, step)
	return err == nil
}

// Skip records a step that was not needed.
func (r *RecoveryReport) Skip(name, detail string) {
	r.Steps = append(r.Steps, RecoveryStep{Name: name, OK: true, Skipped: true, Detail: detail})
}

// VerifyDisabled records whether the state at path no longer asks for protection.
func (r *RecoveryReport) VerifyDisabled(path string) bool {
	saved, _, err := LoadState(path)
	if err == nil && saved.Enabled {
		err = errors.New("the saved state still requests protection")
	}
	return r.Add("verify disabled at next startup", err, "")
}

// Recovery removes the protection of a backend that applies its rules from the
// Yuhaiin process, without the Yuhaiin core or its configuration.
type Recovery struct {
	Store Store
	// Loaded counts the rules or tables that are still loaded.
	Loaded func() (int, error)
	// StopBoot keeps the system from restoring the rules at boot. Optional.
	StopBoot func(context.Context) error
	BootUnit string
	Remove   func() error
	Removed  string
}

// Run saves the disabled state before it removes any rule, so a restart cannot
// apply protection again, and then checks both. It adds its steps to report.
func (r Recovery) Run(ctx context.Context, report RecoveryReport) RecoveryReport {
	state, exists, loadErr := r.Store.Load()
	count, countErr := r.Loaded()
	if !exists && countErr == nil && count == 0 {
		report.Add("Yuhaiin protection present", nil, "no saved state and no protection rules; nothing to remove")
		report.Success = true
		return report
	}
	report.Add("Yuhaiin protection present", nil, fmt.Sprintf("saved state: %v, rules loaded: %v", exists, count != 0))
	if loadErr != nil {
		Quarantine(r.Store.Path)
		state = State{}
	}
	state.Enabled, state.ChangedBy, state.UpdatedAt = false, "recovery", time.Now().Unix()
	ok := report.Add("save disabled state", r.Store.Save(state), "protection will not be restored at the next startup")
	if r.StopBoot != nil {
		ok = report.Add("disable the startup unit", r.StopBoot(ctx), r.BootUnit) && ok
	}
	ok = report.Add("remove protection rules", r.Remove(), r.Removed) && ok
	count, err := r.Loaded()
	if err == nil && count != 0 {
		err = errors.New("protection rules are still loaded")
	}
	ok = report.Add("verify protection rules removed", err, "") && ok
	ok = report.VerifyDisabled(r.Store.Path) && ok
	report.Success = ok
	return report
}
