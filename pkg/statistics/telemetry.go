package statistics

import (
	"cmp"
	"context"
	"database/sql"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	contractconnection "github.com/Asutorufa/yuhaiin/pkg/contract/connection"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/utils/lru"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
)

const telemetryFlushInterval = 15 * time.Second
const telemetryMaintenanceInterval = time.Hour
const telemetryHourlyRetention = 30 * 24 * time.Hour
const telemetryDailyRetention = 365 * 24 * time.Hour
const telemetryValueIDCacheCapacity = 512

type telemetryDimension struct {
	kind  string
	value string
}

type trafficDelta struct {
	upload, download uint64
}

type failureBucket struct {
	dimension telemetryDimension
	hour      int64
}

type dimensionCounter struct {
	dimensions []telemetryDimension
	download   atomic.Uint64
	upload     atomic.Uint64
	removed    atomic.Bool
	recorder   *telemetryRecorder
}

type telemetryRecorder struct {
	db              *sqldb.DB
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	counters        syncmap.SyncMap[*dimensionCounter, struct{}]
	dirty           atomic.Bool
	wakeFlush       chan struct{}
	valueIDs        *lru.SyncLru[telemetryDimension, int64]
	flushMu         sync.Mutex
	pending         map[telemetryDimension]trafficDelta // Owned by flushMu; survives a failed transaction.
	pendingFailures map[failureBucket]uint64            // Owned by flushMu; uses the event's hour even on retry.
	maintenanceMu   sync.Mutex
	lastMaintenance time.Time
}

func newTelemetryRecorder(db *sqldb.DB) *telemetryRecorder {
	ctx, cancel := context.WithCancel(context.Background())
	r := &telemetryRecorder{
		db:        db,
		ctx:       ctx,
		cancel:    cancel,
		wakeFlush: make(chan struct{}, 1),
		valueIDs:  lru.NewSyncLru(lru.WithCapacity[telemetryDimension, int64](telemetryValueIDCacheCapacity)),
	}
	r.wg.Go(r.run)
	return r
}

func (r *telemetryRecorder) run() {
	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
			timerC = nil
		}
	}
	defer stopTimer()

	for {
		select {
		case <-r.ctx.Done():
			return
		case <-r.wakeFlush:
			if timerC == nil {
				if timer == nil {
					timer = time.NewTimer(telemetryFlushInterval)
				} else {
					timer.Reset(telemetryFlushInterval)
				}
				timerC = timer.C
			}
		case <-timerC:
			r.dirty.Store(false)
			r.flush()
			r.compactOldTelemetry(time.Now())
			if r.dirty.Load() || r.hasPendingWork() {
				timer.Reset(telemetryFlushInterval)
				timerC = timer.C
			} else {
				timerC = nil
			}
		}
	}
}

func (r *telemetryRecorder) wake() {
	select {
	case r.wakeFlush <- struct{}{}:
	default:
	}
}

func (r *telemetryRecorder) markDirty() {
	if r == nil || r.db == nil || r.dirty.Load() {
		return
	}
	if r.dirty.CompareAndSwap(false, true) {
		r.wake()
	}
}

func (c *dimensionCounter) markDirty() {
	if c != nil && c.recorder != nil {
		c.recorder.markDirty()
	}
}

func (r *telemetryRecorder) hasPendingWork() bool {
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	return len(r.pending) != 0 || len(r.pendingFailures) != 0
}

func (r *telemetryRecorder) Register(info contractconnection.Connection) *dimensionCounter {
	counter := &dimensionCounter{dimensions: dimensionsForConnection(info), recorder: r}
	if r.db != nil && len(counter.dimensions) != 0 {
		r.counters.Store(counter, struct{}{})
	}
	return counter
}

func (r *telemetryRecorder) Remove(counter *dimensionCounter) {
	if counter == nil {
		return
	}
	// Keep the counter registered until the next batch flush so its final
	// traffic delta is persisted without blocking the connection close path.
	counter.removed.Store(true)
	r.markDirty()
}

func (r *telemetryRecorder) RecordFailure(info contractconnection.Connection) {
	dimensions := dimensionsForConnection(info)
	if len(dimensions) == 0 || r.db == nil {
		return
	}
	hour := time.Now().UTC().Truncate(time.Hour).Unix()
	r.flushMu.Lock()
	if r.pendingFailures == nil {
		r.pendingFailures = make(map[failureBucket]uint64)
	}
	for _, dimension := range dimensions {
		r.pendingFailures[failureBucket{dimension: dimension, hour: hour}]++
	}
	r.flushMu.Unlock()
	r.markDirty()
}

func (r *telemetryRecorder) Close() {
	r.cancel()
	r.wg.Wait()
	r.flush()
	r.compactOldTelemetry(time.Now())
}

func (r *telemetryRecorder) flush() {
	if r.db == nil {
		return
	}
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	if r.pending == nil {
		r.pending = make(map[telemetryDimension]trafficDelta)
	}
	// Aggregate in place: avoid per-flush pointer slices and formatting numbers
	// for an API contract that SQLite never needs. Snapshot removal before Swap
	// so a concurrently closing connection keeps any later increments registered.
	r.counters.Range(func(counter *dimensionCounter, _ struct{}) bool {
		removed := counter.removed.Load()
		download, upload := counter.download.Swap(0), counter.upload.Swap(0)
		if download != 0 || upload != 0 {
			for _, dimension := range counter.dimensions {
				current := r.pending[dimension]
				current.download += download
				current.upload += upload
				r.pending[dimension] = current
			}
		}
		if removed {
			r.counters.Delete(counter)
		}
		return true
	})
	if len(r.pending) != 0 {
		if err := persistTrafficDimensions(context.Background(), r.db, r.valueIDs, r.pending); err != nil {
			// The atomic swaps have consumed the counters. Retain this batch for the
			// next flush, including deltas of connections that have already closed.
			log.Warn("persist telemetry traffic dimensions failed", "err", err)
			return
		}
		// Reuse ordinary batches, but do not retain a high-cardinality burst forever.
		if len(r.pending) > 4096 {
			r.pending = nil
		} else {
			clear(r.pending)
		}
	}
	if len(r.pendingFailures) != 0 {
		if err := persistFailureCounts(context.Background(), r.db, r.valueIDs, r.pendingFailures); err != nil {
			log.Warn("persist telemetry failure dimensions failed", "err", err)
			return
		}
		if len(r.pendingFailures) > 4096 {
			r.pendingFailures = nil
		} else {
			clear(r.pendingFailures)
		}
	}
}

// dimensionsForConnection returns the non-empty dimensions ordered by kind.
func dimensionsForConnection(info contractconnection.Connection) []telemetryDimension {
	rule := ""
	for _, match := range info.MatchHistory {
		rule = cmp.Or(match.RuleName, rule)
	}
	all := [...]telemetryDimension{
		{kind: "addr", value: telemetryAddr(info)},
		{kind: "destination", value: telemetryDestination(info)},
		// ISO country codes from the GeoIP database; empty when it is not set.
		{kind: "geo", value: info.Geo},
		{kind: "inbound", value: cmp.Or(info.InboundName, info.Inbound)},
		{kind: "outbound", value: cmp.Or(info.NodeName, info.NodeID, info.Outbound)},
		{kind: "outboundGeo", value: info.OutboundGeo},
		{kind: "process", value: info.Process},
		{kind: "protocol", value: info.Network.ConnType},
		{kind: "rule", value: rule},
		{kind: "selector", value: info.SelectorName},
		{kind: "source", value: normalizeTelemetrySource(info.Source)},
	}
	result := make([]telemetryDimension, 0, len(all))
	for _, dimension := range all {
		if dimension.value != "" {
			result = append(result, dimension)
		}
	}
	return result
}

func telemetryDestination(info contractconnection.Connection) string {
	if info.FakeIP != "" {
		return ""
	}
	if value := cmp.Or(info.Domain, info.Hosts); value != "" {
		return value
	}
	if info.Destination != "" {
		return info.Destination
	}
	return info.Addr
}

func telemetryAddr(info contractconnection.Connection) string {
	if info.FakeIP != "" && telemetryHost(info.Addr) == telemetryHost(info.FakeIP) {
		return cmp.Or(info.Domain, info.Hosts)
	}
	return info.Addr
}

func telemetryHost(value string) string {
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(value, "[]")
}

func normalizeTelemetrySource(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "http2.h-") {
		if marker := strings.Index(value[len("http2.h-"):], "-2"); marker >= 0 {
			value = value[len("http2.h-")+marker+2:]
		}
	}
	if _, suffix, found := strings.CutLast(value, "["); found {
		if host, _, found := strings.Cut(suffix, "]"); found {
			return host
		}
	}

	if strings.Count(value, ":") == 1 {
		host, port, _ := strings.CutLast(value, ":")
		if host != "" && isDecimal(port) {
			return host
		}
	}
	return value
}

func isDecimal(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

const insertTelemetryValueSQL = `INSERT INTO telemetry_dimension_values(dimension, value)
 VALUES (?, ?) ON CONFLICT(dimension, value) DO NOTHING`
const selectTelemetryValueSQL = `SELECT id FROM telemetry_dimension_values WHERE dimension = ? AND value = ?`
const persistTrafficSQL = `INSERT INTO traffic_dimension_hourly(bucket_start_utc, value_id, upload_bytes, download_bytes)
 VALUES (?, ?, ?, ?) ON CONFLICT(bucket_start_utc, value_id) DO UPDATE SET
 upload_bytes = upload_bytes + excluded.upload_bytes, download_bytes = download_bytes + excluded.download_bytes`
const persistFailureSQL = `INSERT INTO failure_dimension_hourly(bucket_start_utc, value_id, failed_count)
 VALUES (?, ?, ?) ON CONFLICT(bucket_start_utc, value_id) DO UPDATE SET failed_count = failed_count + excluded.failed_count`

// Statements are prepared once per transaction, rather than once per dimension.
// A newly inserted value ID is published only after commit: caching it before
// commit would leave a dangling ID if any later dimension causes a rollback.
type telemetryTransaction struct {
	*sql.Tx
	cache                    *lru.SyncLru[telemetryDimension, int64]
	newIDs                   map[telemetryDimension]int64
	insertValue, selectValue *sql.Stmt
}

func (tx *telemetryTransaction) valueID(ctx context.Context, dimension telemetryDimension) (int64, error) {
	if value, ok := tx.cache.Load(dimension); ok {
		return value, nil
	}
	if value, ok := tx.newIDs[dimension]; ok {
		return value, nil
	}
	if tx.insertValue == nil {
		var err error
		tx.insertValue, err = tx.PrepareContext(ctx, insertTelemetryValueSQL)
		if err != nil {
			return 0, err
		}
		tx.selectValue, err = tx.PrepareContext(ctx, selectTelemetryValueSQL)
		if err != nil {
			return 0, err
		}
	}
	if _, err := tx.insertValue.ExecContext(ctx, dimension.kind, dimension.value); err != nil {
		return 0, err
	}
	var id int64
	if err := tx.selectValue.QueryRowContext(ctx, dimension.kind, dimension.value).Scan(&id); err != nil {
		return 0, err
	}
	if tx.newIDs == nil {
		tx.newIDs = make(map[telemetryDimension]int64)
	}
	tx.newIDs[dimension] = id
	return id, nil
}
func (tx *telemetryTransaction) commit() error {
	if err := tx.Commit(); err != nil {
		return err
	}
	for dimension, id := range tx.newIDs {
		tx.cache.Add(dimension, id)
	}
	return nil
}

func persistTrafficDimensions(ctx context.Context, db *sqldb.DB, valueIDs *lru.SyncLru[telemetryDimension, int64], deltas map[telemetryDimension]trafficDelta) error {
	raw, err := db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	tx := telemetryTransaction{Tx: raw, cache: valueIDs}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, persistTrafficSQL)
	if err != nil {
		return err
	}
	bucket := time.Now().UTC().Truncate(time.Hour).Unix()
	for dimension, counter := range deltas {
		valueID, err := tx.valueID(ctx, dimension)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, bucket, valueID, counter.upload, counter.download); err != nil {
			return err
		}
	}
	return tx.commit()
}
func persistFailureCounts(ctx context.Context, db *sqldb.DB, valueIDs *lru.SyncLru[telemetryDimension, int64], counts map[failureBucket]uint64) error {
	raw, err := db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	tx := telemetryTransaction{Tx: raw, cache: valueIDs}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, persistFailureSQL)
	if err != nil {
		return err
	}
	for bucket, count := range counts {
		valueID, err := tx.valueID(ctx, bucket.dimension)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, bucket.hour, valueID, count); err != nil {
			return err
		}
	}
	return tx.commit()
}

func (r *telemetryRecorder) compactOldTelemetry(now time.Time) {
	if r.db == nil {
		return
	}
	r.maintenanceMu.Lock()
	defer r.maintenanceMu.Unlock()
	if !r.lastMaintenance.IsZero() && now.Sub(r.lastMaintenance) < telemetryMaintenanceInterval {
		return
	}
	r.lastMaintenance = now

	hourlyCutoff := now.UTC().Truncate(time.Hour).Add(-telemetryHourlyRetention).Unix()
	dailyCutoff := now.UTC().Truncate(24 * time.Hour).Add(-telemetryDailyRetention).Unix()
	tx, err := r.db.Write().BeginTx(context.Background(), nil)
	if err != nil {
		log.Warn("begin telemetry maintenance failed", "err", err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	for _, tables := range [][2]string{
		{"traffic_dimension_hourly", "traffic_dimension_daily"},
		{"failure_dimension_hourly", "failure_dimension_daily"},
	} {
		var insert string
		if tables[0] == "traffic_dimension_hourly" {
			insert = `
				INSERT INTO traffic_dimension_daily(bucket_start_utc, value_id, upload_bytes, download_bytes)
				SELECT (bucket_start_utc / 86400) * 86400, value_id, SUM(upload_bytes), SUM(download_bytes)
				FROM traffic_dimension_hourly
				WHERE bucket_start_utc < ?
				GROUP BY (bucket_start_utc / 86400) * 86400, value_id
				ON CONFLICT(bucket_start_utc, value_id) DO UPDATE SET
					upload_bytes = upload_bytes + excluded.upload_bytes,
					download_bytes = download_bytes + excluded.download_bytes`
		} else {
			insert = `
				INSERT INTO failure_dimension_daily(bucket_start_utc, value_id, failed_count)
				SELECT (bucket_start_utc / 86400) * 86400, value_id, SUM(failed_count)
				FROM failure_dimension_hourly
				WHERE bucket_start_utc < ?
				GROUP BY (bucket_start_utc / 86400) * 86400, value_id
				ON CONFLICT(bucket_start_utc, value_id) DO UPDATE SET
					failed_count = failed_count + excluded.failed_count`
		}
		if _, err := tx.ExecContext(context.Background(), insert, hourlyCutoff); err != nil {
			log.Warn("roll up telemetry history failed", "table", tables[0], "err", err)
			return
		}
		if _, err := tx.ExecContext(context.Background(), "DELETE FROM "+tables[0]+" WHERE bucket_start_utc < ?", hourlyCutoff); err != nil {
			log.Warn("delete rolled up telemetry history failed", "table", tables[0], "err", err)
			return
		}
	}
	for _, table := range []string{"traffic_dimension_daily", "failure_dimension_daily"} {
		if _, err := tx.ExecContext(context.Background(), "DELETE FROM "+table+" WHERE bucket_start_utc < ?", dailyCutoff); err != nil {
			log.Warn("delete expired daily telemetry failed", "table", table, "err", err)
			return
		}
	}
	rows, err := tx.QueryContext(context.Background(), `
		SELECT dimension, value
		FROM telemetry_dimension_values
		WHERE NOT EXISTS (SELECT 1 FROM traffic_dimension_hourly WHERE value_id = telemetry_dimension_values.id)
		  AND NOT EXISTS (SELECT 1 FROM traffic_dimension_daily WHERE value_id = telemetry_dimension_values.id)
		  AND NOT EXISTS (SELECT 1 FROM failure_dimension_hourly WHERE value_id = telemetry_dimension_values.id)
		  AND NOT EXISTS (SELECT 1 FROM failure_dimension_daily WHERE value_id = telemetry_dimension_values.id)
	`)
	if err != nil {
		log.Warn("load unused telemetry dimensions failed", "err", err)
		return
	}
	var unusedDimensions []telemetryDimension
	for rows.Next() {
		var dimension telemetryDimension
		if err := rows.Scan(&dimension.kind, &dimension.value); err != nil {
			_ = rows.Close()
			log.Warn("scan unused telemetry dimension failed", "err", err)
			return
		}
		unusedDimensions = append(unusedDimensions, dimension)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		log.Warn("iterate unused telemetry dimensions failed", "err", err)
		return
	}
	_ = rows.Close()
	if _, err := tx.ExecContext(context.Background(), `
		DELETE FROM telemetry_dimension_values
		WHERE NOT EXISTS (SELECT 1 FROM traffic_dimension_hourly WHERE value_id = telemetry_dimension_values.id)
		  AND NOT EXISTS (SELECT 1 FROM traffic_dimension_daily WHERE value_id = telemetry_dimension_values.id)
		  AND NOT EXISTS (SELECT 1 FROM failure_dimension_hourly WHERE value_id = telemetry_dimension_values.id)
		  AND NOT EXISTS (SELECT 1 FROM failure_dimension_daily WHERE value_id = telemetry_dimension_values.id)
	`); err != nil {
		log.Warn("delete unused telemetry dimensions failed", "err", err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Warn("commit telemetry maintenance failed", "err", err)
		return
	}
	if r.valueIDs != nil {
		for _, dimension := range unusedDimensions {
			r.valueIDs.Delete(dimension)
		}
	}
}

func normalizePersistedFakeIPDestinations(db *sqldb.DB) {
	if db == nil {
		return
	}
	ctx := context.Background()
	var normalized string
	if err := db.Read().QueryRowContext(ctx, `
		SELECT value FROM metadata WHERE key = 'telemetry_fakeip_destination_normalized'
	`).Scan(&normalized); err == nil && normalized == "1" {
		return
	}
	fakeIPs := make(map[string]string)
	rows, err := db.Read().QueryContext(ctx, `SELECT ip, domain FROM fakeip_entries ORDER BY last_used_at DESC`)
	if err != nil {
		log.Warn("load fakeip telemetry mappings failed", "err", err)
		return
	}
	for rows.Next() {
		var raw []byte
		var domain string
		if err := rows.Scan(&raw, &domain); err != nil {
			_ = rows.Close()
			log.Warn("scan fakeip telemetry mapping failed", "err", err)
			return
		}
		if addr, ok := netip.AddrFromSlice(raw); ok {
			if _, exists := fakeIPs[addr.String()]; !exists {
				fakeIPs[addr.String()] = domain
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		log.Warn("iterate fakeip telemetry mappings failed", "err", err)
		return
	}
	_ = rows.Close()
	if len(fakeIPs) == 0 {
		return
	}

	tx, err := db.Write().BeginTx(ctx, nil)
	if err != nil {
		log.Warn("begin fakeip telemetry normalization failed", "err", err)
		return
	}
	defer func() { _ = tx.Rollback() }()

	rows, err = tx.QueryContext(ctx, `
		SELECT id, value
		FROM telemetry_dimension_values
		WHERE dimension = 'destination'
	`)
	if err != nil {
		log.Warn("load destination telemetry values failed", "err", err)
		return
	}
	type destinationValue struct {
		id    int64
		value string
	}
	values := make([]destinationValue, 0)
	for rows.Next() {
		var value destinationValue
		if err := rows.Scan(&value.id, &value.value); err != nil {
			_ = rows.Close()
			log.Warn("scan destination telemetry value failed", "err", err)
			return
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		log.Warn("iterate destination telemetry values failed", "err", err)
		return
	}
	_ = rows.Close()

	for _, value := range values {
		host, _, err := net.SplitHostPort(value.value)
		if err != nil {
			continue
		}
		addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			continue
		}
		_, ok := fakeIPs[addr.String()]
		if !ok {
			continue
		}
		for _, table := range []string{"traffic_dimension_hourly", "traffic_dimension_daily"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE value_id = ?", value.id); err != nil {
				log.Warn("delete fakeip traffic destination failed", "table", table, "err", err)
				return
			}
		}
		for _, table := range []string{"failure_dimension_hourly", "failure_dimension_daily"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE value_id = ?", value.id); err != nil {
				log.Warn("delete fakeip failure destination failed", "table", table, "err", err)
				return
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM telemetry_dimension_values WHERE id = ?`, value.id); err != nil {
			log.Warn("delete fakeip telemetry value failed", "err", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		log.Warn("commit fakeip telemetry normalization failed", "err", err)
		return
	}
	if _, err := db.Write().ExecContext(ctx, `
		INSERT INTO metadata(key, value)
		VALUES ('telemetry_fakeip_destination_normalized', '1')
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`); err != nil {
		log.Warn("mark fakeip telemetry normalization failed", "err", err)
	}
}
