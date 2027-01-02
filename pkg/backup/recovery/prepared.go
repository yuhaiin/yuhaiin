package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Asutorufa/yuhaiin/internal/version"
	backuparchive "github.com/Asutorufa/yuhaiin/pkg/backup/archive"
	"github.com/Asutorufa/yuhaiin/pkg/backup/internal/backupfs"
	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	backupstore "github.com/Asutorufa/yuhaiin/pkg/store/backup"
	"github.com/Asutorufa/yuhaiin/pkg/utils/atomicfile"
	"github.com/Asutorufa/yuhaiin/pkg/utils/lockfile"
)

const maxPreparedImportBytes = 4 << 20

type sealedImportFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// importPlanName is reserved: no archive can contain a file with this prefix.
const importPlanName = ".recovery-plan.json"

// preparedImportPlan is stored with the staged files it describes, so that
// another preview cannot replace it. The import record holds its digest, which
// binds it to the preview that the user confirms.
type preparedImportPlan struct {
	Version     int                 `json:"version"`
	Transaction recoveryTransaction `json:"transaction"`
	Files       []sealedImportFile  `json:"files"`
}

// sealImport records the staged contents, including the rewritten databases and
// clone identities that the digests of the archive do not describe.
func sealImport(ctx context.Context, directory string, tx *recoveryTransaction) (digest string, err error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return "", err
	}
	defer root.Close()
	plan := preparedImportPlan{Version: 2, Transaction: *tx}
	var total int64
	for _, move := range tx.Moves {
		if !move.Install {
			continue
		}
		name := filepath.Join(tx.Stage, move.Path)
		if exists, err := backupfs.Destination(root, name, false); err != nil || !exists {
			return "", errors.New("prepared recovery file is unavailable")
		}
		file, err := root.Open(name)
		if err != nil {
			return "", err
		}
		digest, size, hashErr := hashRecoveryOriginal(ctx, file, backuparchive.MaxDataBytes-total)
		if err := errors.Join(hashErr, file.Close()); err != nil {
			return "", err
		}
		total += size
		plan.Files = append(plan.Files, sealedImportFile{Path: move.Path, Size: size, SHA256: digest})
	}
	data, err := json.Marshal(plan)
	if err != nil || len(data) > maxPreparedImportBytes {
		return "", errors.New("prepared recovery plan exceeds its limit")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), atomicfile.WriteFile(filepath.Join(directory, tx.Stage, importPlanName), data, 0o600)
}

func readImportPlan(directory string, item backupstore.RecoveryImportRecord) (*preparedImportPlan, error) {
	changed := errors.New("prepared recovery plan is missing or changed; preview the archive again")
	archive, err := backupfs.ImportPath(item.ID)
	if err != nil {
		return nil, err
	}
	if filepath.Dir(item.Stage) != filepath.Dir(archive) {
		return nil, changed
	}
	name := filepath.Join(item.Stage, importPlanName)
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if exists, err := backupfs.Destination(root, name, false); err != nil || !exists {
		return nil, changed
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPreparedImportBytes+1))
	if err != nil {
		return nil, err
	}
	var plan preparedImportPlan
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != item.Plan || json.Unmarshal(data, &plan) != nil || plan.Version != 2 {
		return nil, changed
	}
	tx := &plan.Transaction
	if tx.ID != item.PreviewID || tx.Stage != item.Stage {
		return nil, changed
	}
	return &plan, tx.validate()
}

// ValidateImportActivation checks the consent to one exact preview before a host
// may stop the service. ActivateImport checks the files again once it owns the
// stopped deployment.
func ValidateImportActivation(ctx context.Context, directory string, item backupstore.RecoveryImportRecord, request contractrecovery.ImportActivateRequest) error {
	_, err := confirmedImportPlan(ctx, directory, item, request)
	return err
}

func confirmedImportPlan(ctx context.Context, directory string, item backupstore.RecoveryImportRecord, request contractrecovery.ImportActivateRequest) (*preparedImportPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	preview := item.Preview
	if (item.State != "previewed" && item.State != "activating") || preview == nil || !item.ExpiresAt.After(time.Now()) {
		return nil, errors.New("recovery preview is unavailable or expired")
	}
	if request.ID != item.ID || request.PreviewID != item.PreviewID {
		return nil, errors.New("the recovery preview changed; review it again")
	}
	if !request.Confirmed {
		return nil, errors.New("restore requires confirmation of the previewed consequences")
	}
	if !preview.Runtime.ManagementAuth {
		return nil, errors.New("the installed Web restore host requires management authentication; use a compatible offline host")
	}
	if build := preview.Manifest.Build; build.Version != version.Version || build.Platform != runtime.GOOS || build.Architecture != runtime.GOARCH {
		return nil, errors.New("web restore requires the same application version and platform; use a reviewed offline migration")
	}
	return readImportPlan(directory, item)
}

// ActivateImport installs a previously authenticated and sealed preview. It
// acquires the existing lifecycle lock and refuses active SQLite owners. The
// ordinary startup transaction remains responsible for commit or rollback.
func ActivateImport(ctx context.Context, directory string, item backupstore.RecoveryImportRecord, request contractrecovery.ImportActivateRequest) (contractrecovery.RestoreResult, error) {
	var empty contractrecovery.RestoreResult
	if item.State != "activating" {
		return empty, errors.New("recovery import has not been admitted for maintenance")
	}
	directory, err := backupfs.CanonicalDirectory(directory)
	if err != nil {
		return empty, err
	}
	plan, err := confirmedImportPlan(ctx, directory, item, request)
	if err != nil {
		return empty, err
	}
	lifecycle, err := lockfile.Acquire(filepath.Join(directory, ".configuration.lock"))
	if err != nil {
		return empty, err
	}
	defer lifecycle.Close()
	if err := requireRecoveryLifecycle(directory, lifecycle); err != nil {
		return empty, err
	}
	if err := GuardMaintenance(directory); err != nil {
		return empty, err
	}
	target, err := recoveryTargetID(ctx, directory)
	if err != nil || target != item.Preview.TargetInstanceID {
		return empty, errors.New("target deployment identity changed after preview")
	}
	if err := verifyImportFiles(ctx, directory, plan); err != nil {
		return empty, err
	}
	tx := &plan.Transaction
	root, err := os.OpenRoot(directory)
	if err != nil {
		return empty, err
	}
	defer root.Close()
	paths := map[string]bool{}
	for i := range tx.Moves {
		move := &tx.Moves[i]
		paths[filepath.ToSlash(move.Path)] = true
		// WAL/SHM/journal files may disappear during the required clean shutdown.
		// Their current originals are still saved if present, never installed.
		if sqliteSidecar(move.Path) {
			move.HadOriginal, err = backupfs.Destination(root, move.Path, false)
			if err != nil {
				return empty, err
			}
		}
	}
	removals, err := recoveryIdentityReplacements(ctx, filepath.Join(directory, tx.Stage), directory)
	if err != nil {
		return empty, err
	}
	for _, path := range removals {
		if !paths[path] {
			return empty, errors.New("protocol identity inventory changed after preview; preview again")
		}
	}
	tx.AdoptStartup = true
	tx.PreviousStartup, err = readRecoveryStartupBinding(directory)
	if err != nil {
		return empty, err
	}
	if err := activateRecoverySet(ctx, directory, tx, nil); err != nil {
		return empty, err
	}
	return recoveryResult(*tx, tx.Phase), nil
}

func sqliteSidecar(path string) bool {
	for _, database := range []string{"state.db", "management.db"} {
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if path == database+suffix {
				return true
			}
		}
	}
	return false
}

func verifyImportFiles(ctx context.Context, directory string, plan *preparedImportPlan) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, sealed := range plan.Files {
		name := filepath.Join(plan.Transaction.Stage, sealed.Path)
		if present, err := backupfs.Destination(root, name, false); err != nil || !present {
			return errors.New("prepared recovery file is missing or aliased")
		}
		file, err := root.Open(name)
		if err != nil {
			return err
		}
		info, statErr := file.Stat()
		digest, size, hashErr := hashRecoveryOriginal(ctx, file, sealed.Size)
		hashErr = errors.Join(statErr, hashErr, file.Close())
		if err := ctx.Err(); err != nil {
			return err
		}
		if hashErr != nil || info.Mode().Perm()&0o077 != 0 || size != sealed.Size || digest != sealed.SHA256 {
			return errors.New("prepared recovery file changed after preview")
		}
	}
	return nil
}
