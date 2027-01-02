package fakeip

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/log"
)

const (
	sqliteFakeIPTouchInterval      = 5 * time.Minute
	sqliteFakeIPTouchFlushInterval = 5 * time.Second
	// Protect recently issued DNS answers, including client caches that outlive the
	// 40-second synthetic DNS TTL. Active connections are additionally pinned.
	fakeIPReuseGrace = time.Hour
)

type SQLiteFakeIPPool struct {
	store            *storagesqlite.Store
	db               *sqldb.DB
	lookupDomainStmt *sql.Stmt
	lookupIPStmt     *sql.Stmt
	current          netip.Addr
	prefix           netip.Prefix
	key              string
	family           int
	index            uint64
	maxNum           uint64
	mu               *sync.RWMutex
	state            *fakeIPPoolState
	cache            *fakeIPCache
	closed           bool
	// see fakeIPPoolState; never evict leased addresses
	active map[netip.Addr]uint32
	// Serialize background and pre-eviction touch commits.
	flushMu      sync.Mutex
	touchMu      sync.Mutex
	touchDomains map[string]int64
	touchIPs     map[netip.Addr]int64
	touchTrigger chan struct{}
	touchStop    chan struct{}
	touchDone    chan struct{}
	closeOnce    sync.Once
}

func NewSQLiteFakeIPPool(path string, prefix netip.Prefix, maxNum int) (*SQLiteFakeIPPool, error) {
	store, err := storagesqlite.Open(context.Background(), path)
	if err != nil {
		return nil, err
	}

	pool, err := newSQLiteFakeIPPool(store.DB(), prefix, maxNum)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	pool.store = store
	return pool, nil
}

func newSQLiteFakeIPPool(db *sqldb.DB, prefix netip.Prefix, maxNum int) (*SQLiteFakeIPPool, error) {
	pool, err := newFakeIPPool(db, prefix, maxNum)
	if err != nil {
		return nil, err
	}
	if err := pool.loadCursor(context.Background()); err != nil {
		return nil, err
	}
	if err := pool.prepare(context.Background()); err != nil {
		return nil, err
	}
	pool.startTouchWorker()
	pool.attachState()
	return pool, nil
}

func newFakeIPPool(db *sqldb.DB, prefix netip.Prefix, maxNum int) (*SQLiteFakeIPPool, error) {
	if db == nil {
		return nil, errors.New("sqlite fakeip db is nil")
	}
	if maxNum <= 0 {
		maxNum = 65536
	}

	prefix = prefix.Masked()
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits < 64 {
		totalIPs := uint64(1) << hostBits
		if uint64(maxNum) > totalIPs {
			maxNum = int(totalIPs)
		}
	}

	pool := &SQLiteFakeIPPool{
		db:      db,
		prefix:  prefix,
		key:     prefix.String(),
		family:  fakeIPFamily(prefix),
		maxNum:  uint64(maxNum),
		current: prefix.Addr().Prev(),
	}
	return pool, nil
}

func (p *SQLiteFakeIPPool) prepare(ctx context.Context) error {
	var err error
	p.lookupDomainStmt, err = p.db.Read().PrepareContext(ctx, `
		SELECT ip, last_used_at
		FROM fakeip_entries
		WHERE family = ? AND prefix = ? AND domain = ?
	`)
	if err != nil {
		return err
	}

	p.lookupIPStmt, err = p.db.Read().PrepareContext(ctx, `
		SELECT domain, last_used_at
		FROM fakeip_entries
		WHERE family = ? AND prefix = ? AND ip = ?
	`)
	if err != nil {
		_ = p.lookupDomainStmt.Close()
		p.lookupDomainStmt = nil
		return err
	}

	return nil
}

func (p *SQLiteFakeIPPool) startTouchWorker() {
	p.touchDomains = map[string]int64{}
	p.touchIPs = map[netip.Addr]int64{}
	p.touchTrigger = make(chan struct{}, 1)
	p.touchStop = make(chan struct{})
	p.touchDone = make(chan struct{})
	go p.runTouchWorker()
}

func (p *SQLiteFakeIPPool) runTouchWorker() {
	defer close(p.touchDone)

	var timer *time.Timer
	var timerC <-chan time.Time
	for {
		select {
		case <-p.touchTrigger:
			if timerC == nil {
				if timer == nil {
					timer = time.NewTimer(sqliteFakeIPTouchFlushInterval)
				} else {
					timer.Reset(sqliteFakeIPTouchFlushInterval)
				}
				timerC = timer.C
			}
		case <-timerC:
			if err := p.flushTouches(context.Background()); err != nil {
				timer.Reset(sqliteFakeIPTouchFlushInterval)
				timerC = timer.C
			} else {
				timerC = nil
			}
		case <-p.touchStop:
			if timer != nil {
				timer.Stop()
			}
			return
		}
	}
}

func (p *SQLiteFakeIPPool) scheduleTouchFlush() {
	select {
	case p.touchTrigger <- struct{}{}:
	default:
	}
}

func fakeIPFamily(prefix netip.Prefix) int {
	if prefix.Addr().Unmap().Is6() {
		return 6
	}
	return 4
}

func (p *SQLiteFakeIPPool) Close() error {
	if p == nil {
		return nil
	}
	var err error
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		if p.touchStop != nil {
			close(p.touchStop)
			<-p.touchDone
		}
		if e := p.flushTouches(context.Background()); e != nil && err == nil {
			err = e
		}
		if p.lookupDomainStmt != nil {
			if e := p.lookupDomainStmt.Close(); e != nil && err == nil {
				err = e
			}
		}
		if p.lookupIPStmt != nil {
			if e := p.lookupIPStmt.Close(); e != nil && err == nil {
				err = e
			}
		}
		p.detachState()
		if p.store != nil {
			if e := p.store.Close(); e != nil && err == nil {
				err = e
			}
		}
	})
	return err
}

func (p *SQLiteFakeIPPool) Prefix() netip.Prefix {
	return p.prefix
}

func (p *SQLiteFakeIPPool) GetFakeIPForDomain(domain string) netip.Addr {
	ctx := context.Background()
	now := time.Now()
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return netip.Addr{}
	}
	ip, ok := p.cachedIP(domain, now)
	p.mu.RUnlock()
	if ok {
		return ip
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return netip.Addr{}
	}

	now = time.Now()
	ip, ok, err := p.getIP(ctx, domain, now)
	if err != nil {
		// The domain may own an address; allocating would replace it.
		log.Warn("read fakeip mapping failed", "err", err)
		return netip.Addr{}
	}
	if ok {
		return ip
	}

	ip, err = p.allocate(ctx, domain, now)
	if err != nil {
		return netip.Addr{}
	}
	return ip
}

// CachedFakeIPForDomain returns the address of domain if that needs no database
// access. It never allocates one.
func (p *SQLiteFakeIPPool) CachedFakeIPForDomain(domain string) (netip.Addr, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return netip.Addr{}, false
	}
	return p.cachedIP(domain, time.Now())
}

func (p *SQLiteFakeIPPool) GetDomainFromIP(ip netip.Addr) (string, bool) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return "", false
	}
	domain, ok := p.cachedDomain(ip, time.Now())
	p.mu.RUnlock()
	if ok {
		return domain, true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return "", false
	}
	return p.getDomainFromIP(ip)
}

// LeaseDomainFromIP atomically resolves and pins a mapping against address
// reuse until its TCP/UDP owner closes. Release may be called more than once.
func (p *SQLiteFakeIPPool) LeaseDomainFromIP(ip netip.Addr) (string, func(), bool) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return "", nil, false
	}
	domain, ok := p.cachedDomain(ip, time.Now())
	if ok {
		p.addLease(ip)
	}
	p.mu.RUnlock()
	if ok {
		return domain, p.releaseLease(ip), true
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return "", nil, false
	}
	domain, ok = p.getDomainFromIP(ip)
	if !ok {
		return "", nil, false
	}
	p.addLease(ip)
	return domain, p.releaseLease(ip), true
}

// addLease is called with mu held, at least for reading.
func (p *SQLiteFakeIPPool) addLease(ip netip.Addr) {
	p.state.activeMu.Lock()
	p.active[ip]++
	p.state.activeMu.Unlock()
}

func (p *SQLiteFakeIPPool) releaseLease(ip netip.Addr) func() {
	return sync.OnceFunc(func() {
		// Eviction holds the write lock from its flush of the touches to its
		// commit. Without the read lock, a release in between would free the
		// address while its touch below is not stored yet.
		p.mu.RLock()
		defer p.mu.RUnlock()
		p.state.activeMu.Lock()
		defer p.state.activeMu.Unlock()
		if p.active[ip] <= 1 {
			delete(p.active, ip)
			// The connection may outlive its last reverse lookup. Start the
			// reuse grace when its final owner stops using the mapping.
			for owner := range p.state.owners {
				if !owner.closed {
					owner.touchIP(ip, time.Now(), 0)
					break
				}
			}
		} else {
			p.active[ip]--
		}
	})
}

func (p *SQLiteFakeIPPool) getDomainFromIP(ip netip.Addr) (string, bool) {
	if !p.prefix.Contains(ip) {
		return "", false
	}

	now := time.Now()
	if domain, ok := p.cachedDomain(ip, now); ok {
		return domain, true
	}
	var domain string
	var lastUsedAt int64
	err := p.lookupIPStmt.QueryRowContext(context.Background(), p.family, p.key, ip.AsSlice()).Scan(&domain, &lastUsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false
	}
	if err != nil {
		return "", false
	}

	p.touchIP(ip, now, lastUsedAt)
	if p.shouldTouch(now, lastUsedAt) {
		lastUsedAt = now.UnixNano()
	}
	p.cache.put(domain, ip, lastUsedAt)
	return domain, true
}

func (p *SQLiteFakeIPPool) cachedIP(domain string, now time.Time) (netip.Addr, bool) {
	index, ok := p.cache.domains[domain]
	if !ok {
		return netip.Addr{}, false
	}
	e := &p.cache.entries[index]
	if e.touch(now) {
		p.touchDomain(domain, now, 0)
	}
	return e.ip, true
}

func (p *SQLiteFakeIPPool) cachedDomain(ip netip.Addr, now time.Time) (string, bool) {
	index, ok := p.cache.ips[ip]
	if !ok {
		return "", false
	}
	e := &p.cache.entries[index]
	if e.touch(now) {
		p.touchIP(ip, now, 0)
	}
	return e.domain, true
}

func (p *SQLiteFakeIPPool) getIP(ctx context.Context, domain string, now time.Time) (netip.Addr, bool, error) {
	if ip, ok := p.cachedIP(domain, now); ok {
		return ip, true, nil
	}
	var ipBytes []byte
	var lastUsedAt int64
	err := p.lookupDomainStmt.QueryRowContext(ctx, p.family, p.key, domain).Scan(&ipBytes, &lastUsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return netip.Addr{}, false, nil
	}
	if err != nil {
		return netip.Addr{}, false, err
	}

	ip, ok := netip.AddrFromSlice(ipBytes)
	if !ok || !p.prefix.Contains(ip) {
		return netip.Addr{}, false, p.deleteDomain(ctx, domain)
	}

	p.touchDomain(domain, now, lastUsedAt)
	if p.shouldTouch(now, lastUsedAt) {
		lastUsedAt = now.UnixNano()
	}
	p.cache.put(domain, ip, lastUsedAt)
	return ip, true, nil
}

func (p *SQLiteFakeIPPool) shouldTouch(now time.Time, lastUsedAt int64) bool {
	return now.UnixNano()-lastUsedAt >= sqliteFakeIPTouchInterval.Nanoseconds()
}

func (p *SQLiteFakeIPPool) touchDomain(domain string, now time.Time, lastUsedAt int64) {
	if !p.shouldTouch(now, lastUsedAt) {
		return
	}

	p.touchMu.Lock()
	wasEmpty := len(p.touchDomains) == 0 && len(p.touchIPs) == 0
	p.touchDomains[domain] = now.UnixNano()
	p.touchMu.Unlock()
	if wasEmpty {
		p.scheduleTouchFlush()
	}
}

func (p *SQLiteFakeIPPool) touchIP(ip netip.Addr, now time.Time, lastUsedAt int64) {
	if !p.shouldTouch(now, lastUsedAt) {
		return
	}

	p.touchMu.Lock()
	wasEmpty := len(p.touchDomains) == 0 && len(p.touchIPs) == 0
	p.touchIPs[ip] = now.UnixNano()
	p.touchMu.Unlock()
	if wasEmpty {
		p.scheduleTouchFlush()
	}
}

func (p *SQLiteFakeIPPool) flushTouches(ctx context.Context) (err error) {
	p.flushMu.Lock()
	defer p.flushMu.Unlock()
	p.touchMu.Lock()
	if len(p.touchDomains) == 0 && len(p.touchIPs) == 0 {
		p.touchMu.Unlock()
		return nil
	}

	domains := p.touchDomains
	ips := p.touchIPs
	p.touchDomains = map[string]int64{}
	p.touchIPs = map[netip.Addr]int64{}
	p.touchMu.Unlock()

	defer func() {
		if err != nil {
			p.requeueTouches(domains, ips)
		}
	}()

	tx, err := p.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for domain, lastUsedAt := range domains {
		if _, err := tx.ExecContext(ctx, `
			UPDATE fakeip_entries
			SET last_used_at = MAX(last_used_at, ?)
			WHERE family = ? AND prefix = ? AND domain = ?
		`, lastUsedAt, p.family, p.key, domain); err != nil {
			return err
		}
	}

	for ip, lastUsedAt := range ips {
		if _, err := tx.ExecContext(ctx, `
			UPDATE fakeip_entries
			SET last_used_at = MAX(last_used_at, ?)
			WHERE family = ? AND prefix = ? AND ip = ?
		`, lastUsedAt, p.family, p.key, ip.AsSlice()); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (p *SQLiteFakeIPPool) requeueTouches(domains map[string]int64, ips map[netip.Addr]int64) {
	p.touchMu.Lock()
	for domain, lastUsedAt := range domains {
		if current := p.touchDomains[domain]; current < lastUsedAt {
			p.touchDomains[domain] = lastUsedAt
		}
	}
	for ip, lastUsedAt := range ips {
		if current := p.touchIPs[ip]; current < lastUsedAt {
			p.touchIPs[ip] = lastUsedAt
		}
	}
	p.touchMu.Unlock()
}

func (p *SQLiteFakeIPPool) deleteDomain(ctx context.Context, domain string) error {
	_, err := p.db.Write().ExecContext(ctx, `
		DELETE FROM fakeip_entries
		WHERE family = ? AND prefix = ? AND domain = ?
	`, p.family, p.key, domain)
	if err == nil {
		p.cache.removeDomain(domain)
	}
	return err
}

func (p *SQLiteFakeIPPool) loadCursor(ctx context.Context) error {
	var idx uint64
	var ipBytes []byte
	err := p.db.Read().QueryRowContext(ctx, `
		SELECT cursor_idx, cursor_ip
		FROM fakeip_cursors
		WHERE family = ? AND prefix = ?
	`, p.family, p.key).Scan(&idx, &ipBytes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load fakeip sqlite cursor failed: %w", err)
	}

	addr, ok := netip.AddrFromSlice(ipBytes)
	if ok && p.prefix.Contains(addr) {
		p.index = idx
		p.current = addr
	}
	return nil
}

// errNoFreeAddress reports that an allocation has to recycle an address.
var errNoFreeAddress = errors.New("fakeip: no free address")

func (p *SQLiteFakeIPPool) allocate(ctx context.Context, domain string, now time.Time) (netip.Addr, error) {
	addr, err := p.allocateFrom(ctx, domain, now, p.nextAvailable)
	if !errors.Is(err, errNoFreeAddress) {
		return addr, err
	}
	// Publish pending lazy touches before deciding which old address may be
	// recycled. Otherwise a recently used entry could look hours old in SQL.
	// The flush needs the only write connection, so it cannot be nested.
	for owner := range p.state.owners {
		if err := owner.flushTouches(ctx); err != nil {
			return netip.Addr{}, err
		}
	}
	return p.allocateFrom(ctx, domain, now, func(ctx context.Context, tx *sql.Tx) (netip.Addr, error) {
		return p.evictLRU(ctx, tx, now)
	})
}

// allocateFrom gives domain the address that pick returns.
func (p *SQLiteFakeIPPool) allocateFrom(ctx context.Context, domain string, now time.Time, pick func(context.Context, *sql.Tx) (netip.Addr, error)) (netip.Addr, error) {
	tx, err := p.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = tx.Rollback() }()

	addr, err := pick(ctx, tx)
	if err != nil {
		return netip.Addr{}, err
	}

	if err := p.storeEntry(ctx, tx, domain, addr, now); err != nil {
		return netip.Addr{}, err
	}
	if err := p.saveCursor(ctx, tx, now); err != nil {
		return netip.Addr{}, err
	}
	if err := tx.Commit(); err != nil {
		return netip.Addr{}, err
	}
	p.cache.put(domain, addr, now.UnixNano())
	return addr, nil
}

func (p *SQLiteFakeIPPool) entryCount(ctx context.Context, tx *sql.Tx) (uint64, error) {
	var count uint64
	err := tx.QueryRowContext(ctx, `
		SELECT entry_count
		FROM fakeip_pool_counts
		WHERE family = ? AND prefix = ?
	`, p.family, p.key).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return count, err
}

// evictLRU never recycles a recently returned or actively leased address.
// If every entry is protected, allocation fails closed instead of silently
// resolving an old client-side FakeIP to an unrelated domain.
func (p *SQLiteFakeIPPool) evictLRU(ctx context.Context, tx *sql.Tx, now time.Time) (netip.Addr, error) {
	// Lazy touches can leave the stored timestamp up to one touch interval
	// behind actual use; include that window before starting address reuse.
	cutoff := now.Add(-fakeIPReuseGrace - sqliteFakeIPTouchInterval)
	rows, err := tx.QueryContext(ctx, `
		SELECT domain, ip
		FROM fakeip_entries
		WHERE family = ? AND prefix = ? AND last_used_at < ?
		ORDER BY last_used_at ASC, created_at ASC
	`, p.family, p.key, cutoff.UnixNano())
	if err != nil {
		return netip.Addr{}, err
	}
	var domain string
	var addr netip.Addr
	for rows.Next() {
		var ipBytes []byte
		if err = rows.Scan(&domain, &ipBytes); err != nil {
			break
		}
		var ok bool
		addr, ok = netip.AddrFromSlice(ipBytes)
		if !ok || !p.prefix.Contains(addr) {
			err = errors.New("invalid fakeip lru address")
			break
		}
		if p.active[addr] == 0 {
			break
		}
		addr = netip.Addr{}
	}
	if err == nil {
		err = rows.Err()
	}
	if closeErr := rows.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if !addr.IsValid() {
		return netip.Addr{}, errors.New("fakeip: pool exhausted; all mappings are recent or active")
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM fakeip_entries
		WHERE family = ? AND prefix = ? AND domain = ? AND ip = ?
	`, p.family, p.key, domain, addr.AsSlice()); err != nil {
		return netip.Addr{}, err
	}
	return addr, nil
}

func (p *SQLiteFakeIPPool) nextAvailable(ctx context.Context, tx *sql.Tx) (netip.Addr, error) {
	count, err := p.entryCount(ctx, tx)
	if err != nil {
		return netip.Addr{}, err
	}
	if count >= p.maxNum {
		return netip.Addr{}, errNoFreeAddress
	}

	limit := p.maxNum
	if limit == 0 {
		limit = 1
	}
	for range limit {
		addr := p.rotateNext()
		if p.active[addr] > 0 {
			continue
		}
		exists, err := p.ipExists(ctx, tx, addr)
		if err != nil {
			return netip.Addr{}, err
		}
		if !exists {
			return addr, nil
		}
	}
	return netip.Addr{}, errNoFreeAddress
}

func (p *SQLiteFakeIPPool) rotateNext() netip.Addr {
	next := p.current.Next()
	p.index++

	if !p.prefix.Contains(next) || p.index > p.maxNum {
		p.current = p.prefix.Addr()
		p.index = 1
		return p.current
	}

	p.current = next
	return p.current
}

func (p *SQLiteFakeIPPool) ipExists(ctx context.Context, tx *sql.Tx, addr netip.Addr) (bool, error) {
	var exists int
	err := tx.QueryRowContext(ctx, `
		SELECT 1
		FROM fakeip_entries
		WHERE family = ? AND prefix = ? AND ip = ?
		LIMIT 1
	`, p.family, p.key, addr.AsSlice()).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (p *SQLiteFakeIPPool) storeEntry(ctx context.Context, tx *sql.Tx, domain string, addr netip.Addr, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM fakeip_entries
		WHERE family = ? AND prefix = ? AND ip = ? AND domain <> ?
	`, p.family, p.key, addr.AsSlice(), domain); err != nil {
		return err
	}

	_, err := tx.ExecContext(ctx, `
		INSERT INTO fakeip_entries(family, prefix, domain, ip, created_at, last_used_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(family, prefix, domain) DO UPDATE SET
			ip = excluded.ip,
			last_used_at = excluded.last_used_at
	`, p.family, p.key, domain, addr.AsSlice(), now.UnixNano(), now.UnixNano())
	return err
}

func (p *SQLiteFakeIPPool) saveCursor(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO fakeip_cursors(family, prefix, cursor_ip, cursor_idx, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(family, prefix) DO UPDATE SET
			cursor_ip = excluded.cursor_ip,
			cursor_idx = excluded.cursor_idx,
			updated_at = excluded.updated_at
	`, p.family, p.key, p.current.AsSlice(), p.index, now.UnixNano())
	return err
}
