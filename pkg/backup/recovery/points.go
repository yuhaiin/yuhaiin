package recovery

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"uuid"

	backupfs "github.com/Asutorufa/yuhaiin/pkg/backup/internal/backupfs"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	backupstore "github.com/Asutorufa/yuhaiin/pkg/store/backup"
	"github.com/Asutorufa/yuhaiin/pkg/utils/lockfile"
)

const (
	pointPrefix   = ".recovery-point-"
	pruningPrefix = ".recovery-pruning-"
)
const maxPointCleanup = 32

type pointRecord struct {
	id      string
	created time.Time
	state   string
}

func pointName(id string) string        { return pointPrefix + id }
func pointGarbageName(id string) string { return pruningPrefix + id }
func validPointID(value string) bool {
	u, err := uuid.Parse(value)
	return err == nil && u != uuid.Nil() && u.String() == value
}

// PrunePoints is the offline command. It never stops a running deployment or
// opens a live DB writable; the ordinary lifecycle owner excludes restoration.
func PrunePoints(ctx context.Context, directory string, policy contract.PointRetention, maintenance bool) (contract.PointCleanup, error) {
	if !maintenance {
		return contract.PointCleanup{}, errors.New("local rollback-copy deletion requires confirmed stopped writers")
	}
	directory, err := backupfs.CanonicalDirectory(directory)
	if err != nil {
		return contract.PointCleanup{}, err
	}
	owner, err := lockfile.Acquire(filepath.Join(directory, ".configuration.lock"))
	if err != nil {
		return contract.PointCleanup{}, err
	}
	defer owner.Close()
	if err := requireRecoveryLifecycle(directory, owner); err != nil {
		return contract.PointCleanup{}, err
	}
	return PrunePointsWithLifecycle(ctx, directory, owner, policy)
}

// PrunePointsWithLifecycle is used at CLI startup under its already-held owner,
// before serving management requests. Only finalized old point directories are
// eligible; active/live databases and archives are never cleanup destinations.
func PrunePointsWithLifecycle(ctx context.Context, directory string, owner *os.File, policy contract.PointRetention) (contract.PointCleanup, error) {
	result := contract.PointCleanup{Deleted: []string{}}
	if !policy.Enabled {
		return result, nil
	}
	policy, err := backupstore.NormalizePointRetention(policy)
	if err != nil {
		return result, err
	}
	if err := requireLifecycleOwner(directory, owner); err != nil {
		return result, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return result, err
	}
	defer root.Close()
	pins := map[string]bool{}
	tx, err := readRecoveryTransaction(directory)
	if err != nil {
		return result, err
	}
	if tx != nil {
		pins[tx.ID] = true
	}
	latest, err := LastResult(directory)
	if err != nil {
		return result, err
	}
	if latest != nil {
		pins[latest.TransactionID] = true
	}
	if err := pinConfiguredPoints(ctx, directory, pins); err != nil {
		return result, errors.New("cannot inspect configured local-copy references; cleanup refused")
	}
	if err := sweepPrunedPoints(ctx, directory, root, pins); err != nil {
		return result, err
	}
	points, unknown, err := readPointRecords(ctx, root)
	if err != nil {
		return result, err
	}
	result.Protected = unknown
	slices.SortFunc(points, func(a, b pointRecord) int {
		if value := b.created.Compare(a.created); value != 0 {
			return value
		}
		return strings.Compare(a.id, b.id)
	})
	for _, point := range points {
		if point.state == "committed" {
			pins[point.id] = true
			break
		}
	}
	now := time.Now()
	for index, point := range points {
		if pins[point.id] || index == 0 || point.created.After(now) {
			result.Protected++
			continue
		}
		if index < policy.KeepCount && now.Sub(point.created) <= time.Duration(policy.KeepDays)*24*time.Hour {
			result.Retained++
			continue
		}
		if len(result.Deleted) >= maxPointCleanup {
			result.Retained++
			continue
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if err := requireUnusedPoint(directory, point.id); err != nil {
			result.Protected++
			continue
		}
		// The rename comes first: an interrupted deletion never leaves a partial
		// directory that looks like a usable copy, and the next run sweeps it.
		if err := root.Rename(pointName(point.id), pointGarbageName(point.id)); err != nil {
			return result, err
		}
		if err := backupfs.SyncDirectory(directory); err != nil {
			return result, err
		}
		if err := root.RemoveAll(pointGarbageName(point.id)); err != nil {
			return result, err
		}
		result.Deleted = append(result.Deleted, point.id)
	}
	return result, nil
}

func readPointRecords(ctx context.Context, root *os.Root) ([]pointRecord, int, error) {
	directory, err := root.Open(".")
	if err != nil {
		return nil, 0, err
	}
	defer directory.Close()
	var points []pointRecord
	unknown, scanned := 0, 0
	for {
		entries, readErr := directory.ReadDir(128)
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, 0, err
			}
			scanned++
			if scanned > 16384 {
				return nil, 0, errors.New("local rollback-copy directory scan exceeds its bound")
			}
			id, point := strings.CutPrefix(entry.Name(), pointPrefix)
			if !point {
				continue
			}
			if !validPointID(id) || !entry.IsDir() {
				unknown++
				continue
			}
			record, err := readPointRecord(root, id)
			if err != nil {
				unknown++
				continue
			}
			points = append(points, record)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, 0, readErr
		}
	}
	return points, unknown, nil
}

func readPointRecord(root *os.Root, id string) (pointRecord, error) {
	point, err := root.OpenRoot(pointName(id))
	if err != nil {
		return pointRecord{}, err
	}
	defer point.Close()
	info, err := point.Lstat(filepath.Join(".recovery-meta", "transaction.json"))
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRecoveryJournalBytes {
		return pointRecord{}, errors.New("unowned local rollback-copy metadata")
	}
	file, err := point.Open(filepath.Join(".recovery-meta", "transaction.json"))
	if err != nil {
		return pointRecord{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxRecoveryJournalBytes+1))
	if err != nil || len(data) > maxRecoveryJournalBytes {
		return pointRecord{}, errors.New("rollback-copy metadata exceeds its bound")
	}
	var tx recoveryTransaction
	if err := json.Unmarshal(data, &tx); err != nil {
		return pointRecord{}, err
	}
	if tx.ID != id || !slices.Contains([]string{"committed", "rolled_back"}, tx.Phase) {
		return pointRecord{}, errors.New("local rollback-copy is not finalized")
	}
	for _, move := range tx.Moves {
		if move.HadOriginal && move.OriginalSHA256 == "" {
			return pointRecord{}, errors.New("rollback-copy metadata lacks original integrity")
		}
	}
	state := tx.Phase
	tx.Phase = "committed"
	if err := tx.validate(); err != nil {
		return pointRecord{}, err
	}
	return pointRecord{id: id, created: tx.CreatedAt, state: state}, nil
}

// sweepPrunedPoints finishes deletions that an earlier run did not complete.
func sweepPrunedPoints(ctx context.Context, directory string, root *os.Root, pins map[string]bool) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id, pruning := strings.CutPrefix(entry.Name(), pruningPrefix)
		if !pruning || !validPointID(id) || !entry.IsDir() || pins[id] || requireUnusedPoint(directory, id) != nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := root.RemoveAll(entry.Name()); err != nil {
			return err
		}
	}
	// Earlier versions also kept a journal of the deletion in progress.
	if err := root.Remove(".recovery-point-cleanup.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func requireUnusedPoint(directory, id string) error {
	var paths []string
	for _, name := range []string{pointName(id), pointGarbageName(id)} {
		for _, database := range []string{"state.db", "management.db"} {
			paths = append(paths, filepath.Join(directory, name, database))
		}
	}
	return sqlite.RequireClosed(paths...)
}
