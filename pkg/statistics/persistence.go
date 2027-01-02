package statistics

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contractconnection "github.com/Asutorufa/yuhaiin/pkg/contract/connection"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/log"
)

func prepareStatisticStatement(db *sqldb.DB, query string) *sql.Stmt {
	if db == nil {
		return nil
	}
	stmt, err := db.Write().PrepareContext(context.Background(), query)
	if err != nil {
		log.Warn("prepare statistic statement failed", "err", err)
	}
	return stmt
}

func closeStatisticStatement(stmt *sql.Stmt) error {
	if stmt == nil {
		return nil
	}
	return stmt.Close()
}

func execStatisticStatement(ctx context.Context, tx *sql.Tx, stmt *sql.Stmt, db *sqldb.DB, query string, args ...any) error {
	var err error
	switch {
	case tx != nil && stmt != nil:
		_, err = tx.StmtContext(ctx, stmt).ExecContext(ctx, args...)
	case tx != nil:
		_, err = tx.ExecContext(ctx, query, args...)
	case stmt != nil:
		_, err = stmt.ExecContext(ctx, args...)
	default:
		_, err = db.Write().ExecContext(ctx, query, args...)
	}
	return err
}

const (
	connectionPersistenceDelay = 750 * time.Millisecond
)

type connectionHistoryKey struct {
	protocol, addr, process string
}

type pendingConnectionHistory struct {
	info     contractconnection.Connection
	count    uint64
	lastSeen int64
}

// connectionPersistence writes the history of opened connections in batches.
// Connections to the same destination within a batch share one row.
type connectionPersistence struct {
	db      *sqldb.DB
	history *SQLiteHistory

	mu       sync.Mutex
	flushMu  sync.Mutex
	historyQ map[connectionHistoryKey]pendingConnectionHistory
	pruner   historyPruner

	trigger   chan struct{}
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newConnectionPersistence(db *sqldb.DB, history *SQLiteHistory) *connectionPersistence {
	if db == nil || history == nil {
		return nil
	}
	p := &connectionPersistence{
		db:       db,
		history:  history,
		historyQ: make(map[connectionHistoryKey]pendingConnectionHistory),
		trigger:  make(chan struct{}, 1),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	go p.run()
	return p
}

func (p *connectionPersistence) Store(info contractconnection.Connection) {
	p.mu.Lock()
	key := connectionHistoryKey{info.Network.ConnType, info.Addr, info.Process}
	pending := p.historyQ[key]
	pending.info = info
	pending.count++
	pending.lastSeen = time.Now().Unix()
	p.historyQ[key] = pending
	p.mu.Unlock()
	select {
	case p.trigger <- struct{}{}:
	default:
	}
}

func (p *connectionPersistence) run() {
	runPersistenceWorker(p.stop, p.trigger, p.done, connectionPersistenceDelay,
		func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			return len(p.historyQ) >= sqlitePersistenceBatchSize
		},
		p.flush, "connections")
}

func (p *connectionPersistence) flush() error {
	p.flushMu.Lock()
	defer p.flushMu.Unlock()

	p.mu.Lock()
	if len(p.historyQ) == 0 {
		p.mu.Unlock()
		return nil
	}
	historyQ := p.historyQ
	p.historyQ = make(map[connectionHistoryKey]pendingConnectionHistory)
	p.mu.Unlock()

	if err := p.write(historyQ); err != nil {
		p.requeue(historyQ)
		return err
	}
	return nil
}

func (p *connectionPersistence) write(historyQ map[connectionHistoryKey]pendingConnectionHistory) error {
	ctx := context.Background()
	tx, err := p.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, pending := range historyQ {
		data, err := encodeStatisticJSON(&pending.info)
		if err != nil {
			return err
		}
		if err := p.history.pushCountEncoded(ctx, tx, pending.info, data, pending.lastSeen, pending.count); err != nil {
			return err
		}
	}
	return p.pruner.commit(ctx, tx, pruneConnectionHistorySQL, len(historyQ))
}

func (p *connectionPersistence) requeue(historyQ map[connectionHistoryKey]pendingConnectionHistory) {
	p.mu.Lock()
	for key, old := range historyQ {
		current, exists := p.historyQ[key]
		if !exists {
			p.historyQ[key] = old
			continue
		}
		current.count += old.count
		if old.lastSeen > current.lastSeen {
			current.info, current.lastSeen = old.info, old.lastSeen
		}
		p.historyQ[key] = current
	}
	p.mu.Unlock()
}

func (p *connectionPersistence) Close() error {
	if p == nil {
		return nil
	}
	var err error
	p.closeOnce.Do(func() {
		close(p.stop)
		<-p.done
		err = p.flush()
	})
	return err
}

// pruneDue reports whether added rows can have put a table noticeably above its
// limit. Queries apply the exact limit, so the rows beyond it only take space.
func pruneDue(added, limit int) bool { return added >= max(1, limit/10) }

// historyPruner bounds a history table to about configuration.HistorySize rows.
// Finding the excess reads the whole index, so it does not run for each batch.
// The zero value prunes with the first batch, which covers an earlier process.
type historyPruner struct {
	started bool
	added   int // since the last pruning
}

// commit prunes if due, and commits the transaction that added rows.
func (p *historyPruner) commit(ctx context.Context, tx *sql.Tx, query string, added int) error {
	prune := !p.started || pruneDue(p.added+added, int(configuration.HistorySize))
	if prune {
		if err := pruneHistoryRows(ctx, tx, query, configuration.HistorySize); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if p.started = true; prune {
		p.added = 0
	} else {
		p.added += added
	}
	return nil
}
