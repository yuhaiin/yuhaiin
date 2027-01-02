package protection

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/contract/sysnet"
)

const stateVersion = 1

// State is the saved protection state. It is the single source of truth for
// whether protection is requested: the core asks for it, and the command
// line recovery changes it without the core.
type State struct {
	Version     int  `json:"version"`
	Enabled     bool `json:"enabled"`
	StartAtBoot bool `json:"startAtBoot"`
	// Policy is the persistent part of the last applied policy.
	Policy Policy `json:"policy"`
	// Token is the macOS PF enable reference taken in boot session TokenBoot.
	Token     string `json:"token,omitzero"`
	TokenBoot string `json:"tokenBoot,omitzero"`
	// AppliedBoot is the boot session protection was last applied in.
	AppliedBoot string `json:"appliedBoot,omitzero"`
	GroupID     int    `json:"groupId,omitzero"`
	UpdatedAt   int64  `json:"updatedAt,omitzero"`
	// ChangedBy records who changed Enabled last (api, cli, recovery).
	ChangedBy string `json:"changedBy,omitzero"`
}

// ErrCorrupt marks a state file that exists but cannot be read.
var ErrCorrupt = errors.New("the saved protection state is damaged")

// LoadState reads path. A missing file is the zero state with exists false.
func LoadState(path string) (s State, exists bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{Version: stateVersion}, false, nil
	}
	if err != nil {
		return State{}, true, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, true, fmt.Errorf("%w: %s: %v", ErrCorrupt, path, err)
	}
	if s.Version != stateVersion {
		return State{}, true, fmt.Errorf("%w: %s: unknown version %d", ErrCorrupt, path, s.Version)
	}
	if s.Enabled {
		if err := s.Policy.Validate(); err != nil {
			return State{}, true, fmt.Errorf("%w: %s: %v", ErrCorrupt, path, err)
		}
	}
	return s, true, nil
}

// SaveState writes s durably (synced temporary file, rename, synced
// directory). The directory is created root-only.
func SaveState(path string, s State) error {
	s.Version = stateVersion
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(s, json.Deterministic(true))
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(path, data, 0o600); err != nil {
		return err
	}
	// Read back what was written: success is only reported for a state
	// that is really on disk.
	check, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(check, data) {
		return fmt.Errorf("%s: written state does not read back", path)
	}
	return nil
}

// Quarantine moves a damaged state file aside so it can be inspected.
func Quarantine(path string) { _ = os.Rename(path, path+".damaged") }

// Store is the saved state of a backend that applies its rules from the
// Yuhaiin process (Linux and Windows).
type Store struct {
	Path string
	// Prepare restricts the state directory before a write. Nil leaves the
	// file mode as the only protection.
	Prepare func() error
	// RecoveryHint tells the user how to disable protection when the state
	// cannot be saved.
	RecoveryHint string
}

func (s Store) Load() (State, bool, error) { return LoadState(s.Path) }

func (s Store) Save(state State) error {
	if s.Prepare != nil {
		if err := s.Prepare(); err != nil {
			return err
		}
	}
	return SaveState(s.Path, state)
}

// Enable saves that p is wanted. Backends call it before they apply p.
func (s Store) Enable(p Policy) error {
	state, _, _ := s.Load()
	state.Enabled, state.StartAtBoot, state.ChangedBy, state.UpdatedAt = true, p.StartAtBoot, "api", time.Now().Unix()
	state.Policy = p.Persistent().Normalize()
	if err := s.Save(state); err != nil {
		return Problem(sysnet.ProblemState, "Cannot save the protection state: "+err.Error(), "Nothing was changed")
	}
	return nil
}

// Update saves the persistent part of p when it changed and returns the policy
// to apply, or false while protection is disabled.
func (s Store) Update(p Policy) (Policy, bool, error) {
	state, _, err := s.Load()
	if err != nil || !state.Enabled {
		return p, false, err
	}
	persistent := p.Persistent().Normalize()
	if persistent.Fingerprint() != state.Policy.Fingerprint() {
		state.Policy, state.UpdatedAt = persistent, time.Now().Unix()
		if err := s.Save(state); err != nil {
			return p, false, Problem(sysnet.ProblemState, "Cannot save the protection state: "+err.Error(), "")
		}
	}
	p.StartAtBoot = state.StartAtBoot
	return p, true, nil
}

// Disable saves that protection is off. Backends call it before they remove
// their rules, so a restart in between cannot bring protection back.
func (s Store) Disable() error {
	state, _, _ := s.Load()
	state.Enabled, state.ChangedBy, state.UpdatedAt = false, "api", time.Now().Unix()
	if err := s.Save(state); err != nil {
		return Problem(sysnet.ProblemState, "Cannot save the disabled state, so protection was left on: "+err.Error(), s.RecoveryHint)
	}
	return nil
}

// ProblemOf returns the problem err carries, or one with code and err's text.
func ProblemOf(err error, code string) sysnet.ProtectionProblem {
	if problem, ok := errors.AsType[*ProblemError](err); ok {
		return problem.Problem
	}
	return sysnet.ProtectionProblem{Code: code, Message: err.Error()}
}
