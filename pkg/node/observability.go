package node

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/storage/sqldb"
)

const nodeMetricsInterval = 5 * time.Second
const recentNodeObservation = 2 * time.Minute

// nodeTotals are persisted separately from ephemeral active connection counts.
type nodeTotals struct {
	ThroughputHistory []contract.ThroughputMeasurement `json:"throughputHistory,omitempty"`
	TCPHealth         contract.ChannelHealth           `json:"tcpHealth"`
	UDPHealth         contract.ChannelHealth           `json:"udpHealth"`
	UploadThroughput  contract.ThroughputMeasurement   `json:"uploadThroughput"`
	Throughput        contract.ThroughputMeasurement   `json:"throughput"`
	UploadBytes       uint64                           `json:"uploadBytes"`
	DownloadBytes     uint64                           `json:"downloadBytes"`
	UDPSentPackets    uint64                           `json:"udpSentPackets"`
	UDPRecvPackets    uint64                           `json:"udpRecvPackets"`
	TCPAttempts       uint64                           `json:"tcpAttempts"`
	TCPConnections    uint64                           `json:"tcpConnections"`
	UDPAttempts       uint64                           `json:"udpAttempts"`
	UDPSessions       uint64                           `json:"udpSessions"`
	PingAttempts      uint64                           `json:"pingAttempts"`
	Failures          uint64                           `json:"failures"`
	LastSuccessAt     int64                            `json:"lastSuccessAt"`
	LastFailureAt     int64                            `json:"lastFailureAt"`
	LastUsedAt        int64                            `json:"lastUsedAt"`
	LastError         string                           `json:"lastError,omitempty"`
	Probes            map[string]contract.ProbeStatus  `json:"probes,omitempty"`
}

type nodeCounters struct {
	generation                                           atomic.Uint64
	circuitListeners                                     atomic.Pointer[nodeCircuitListeners]
	throughputHistory                                    []contract.ThroughputMeasurement
	tcpHealth, udpHealth                                 contract.ChannelHealth
	throughput, uploadThroughput                         contract.ThroughputMeasurement
	upload, download, udpSent, udpReceived               atomic.Uint64
	tcpAttempts, tcpConnected, udpAttempts, udpConnected atomic.Uint64
	pingAttempts, failures                               atomic.Uint64
	activeTCP, activeUDP                                 atomic.Int64
	uploadBps, downloadBps                               atomic.Uint64
	lastSuccess, lastFailure, lastUsed                   atomic.Int64
	mu                                                   sync.Mutex
	lastError                                            string
	probes                                               map[string]contract.ProbeStatus
	trafficWindow                                        nodeTrafficWindow
	window                                               atomic.Pointer[contract.TrafficWindow]
	selectionHealth                                      *selectionHealthSnapshot
	tcpProbeFailedAt                                     int64
}

func (n *nodeCounters) snapshot() nodeTotals {
	v := nodeTotals{
		UploadBytes: n.upload.Load(), DownloadBytes: n.download.Load(),
		UDPSentPackets: n.udpSent.Load(), UDPRecvPackets: n.udpReceived.Load(),
		TCPAttempts: n.tcpAttempts.Load(), TCPConnections: n.tcpConnected.Load(),
		UDPAttempts: n.udpAttempts.Load(), UDPSessions: n.udpConnected.Load(),
		PingAttempts: n.pingAttempts.Load(), Failures: n.failures.Load(),
		LastSuccessAt: n.lastSuccess.Load(), LastFailureAt: n.lastFailure.Load(),
		LastUsedAt: n.lastUsed.Load(),
	}
	n.mu.Lock()
	v.lastErrorAndProbes(n)
	n.mu.Unlock()
	return v
}

func (v *nodeTotals) lastErrorAndProbes(n *nodeCounters) {
	v.LastError = n.lastError
	v.Probes = maps.Clone(n.probes)
	v.TCPHealth, v.UDPHealth = cloneHealth(n.tcpHealth), cloneHealth(n.udpHealth)
	v.Throughput, v.UploadThroughput = n.throughput, n.uploadThroughput
	v.ThroughputHistory = slices.Clone(n.throughputHistory)
}

// equal replaces reflect.DeepEqual in the periodic flush: boxing these large
// structs into interfaces copied both to the heap for every node every tick.
// Empty and nil collections compare equal; both persist as omitted JSON.
func (v *nodeTotals) equal(o *nodeTotals) bool {
	return v.UploadBytes == o.UploadBytes && v.DownloadBytes == o.DownloadBytes &&
		v.UDPSentPackets == o.UDPSentPackets && v.UDPRecvPackets == o.UDPRecvPackets &&
		v.TCPAttempts == o.TCPAttempts && v.TCPConnections == o.TCPConnections &&
		v.UDPAttempts == o.UDPAttempts && v.UDPSessions == o.UDPSessions &&
		v.PingAttempts == o.PingAttempts && v.Failures == o.Failures &&
		v.LastSuccessAt == o.LastSuccessAt && v.LastFailureAt == o.LastFailureAt &&
		v.LastUsedAt == o.LastUsedAt && v.LastError == o.LastError &&
		v.Throughput == o.Throughput && v.UploadThroughput == o.UploadThroughput &&
		slices.Equal(v.ThroughputHistory, o.ThroughputHistory) &&
		healthEqual(&v.TCPHealth, &o.TCPHealth) && healthEqual(&v.UDPHealth, &o.UDPHealth) &&
		maps.EqualFunc(v.Probes, o.Probes, probeEqual)
}

// unchangedSince reports whether snapshot() would currently equal saved,
// without cloning histories or probes. upload and download are the values the
// caller already loaded for rate sampling, so both views agree.
func (n *nodeCounters) unchangedSince(saved *nodeTotals, upload, download uint64, now time.Time) bool {
	if saved.UploadBytes != upload || saved.DownloadBytes != download ||
		saved.UDPSentPackets != n.udpSent.Load() || saved.UDPRecvPackets != n.udpReceived.Load() ||
		saved.TCPAttempts != n.tcpAttempts.Load() || saved.TCPConnections != n.tcpConnected.Load() ||
		saved.UDPAttempts != n.udpAttempts.Load() || saved.UDPSessions != n.udpConnected.Load() ||
		saved.PingAttempts != n.pingAttempts.Load() || saved.Failures != n.failures.Load() ||
		saved.LastSuccessAt != n.lastSuccess.Load() || saved.LastFailureAt != n.lastFailure.Load() ||
		saved.LastUsedAt != n.lastUsed.Load() {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return saved.LastError == n.lastError &&
		saved.Throughput == n.throughput && saved.UploadThroughput == n.uploadThroughput &&
		slices.Equal(saved.ThroughputHistory, n.throughputHistory) &&
		liveHealthEqual(&n.tcpHealth, &saved.TCPHealth, now) && liveHealthEqual(&n.udpHealth, &saved.UDPHealth, now) &&
		maps.EqualFunc(n.probes, saved.Probes, probeEqual)
}

// liveHealthEqual compares a live history with cloneHealth's output without
// copying it. Histories that still need sequence normalization report a change.
func liveHealthEqual(live, saved *contract.ChannelHealth, now time.Time) bool {
	if live.Sequence == 0 && len(live.Samples) != 0 {
		return false
	}
	state := live.State
	if len(live.Samples) == 0 || now.UnixMilli()-live.Samples[len(live.Samples)-1].At > recentNodeObservation.Milliseconds() {
		state = "unknown"
	}
	return state == saved.State && live.Sequence == saved.Sequence &&
		live.ConsecutiveFailures == saved.ConsecutiveFailures && live.ConsecutiveSuccesses == saved.ConsecutiveSuccesses &&
		slices.Equal(live.Samples, saved.Samples) && slices.Equal(live.LatencySamples, saved.LatencySamples)
}

func healthEqual(a, b *contract.ChannelHealth) bool {
	return a.Sequence == b.Sequence && a.State == b.State &&
		a.ConsecutiveFailures == b.ConsecutiveFailures && a.ConsecutiveSuccesses == b.ConsecutiveSuccesses &&
		slices.Equal(a.Samples, b.Samples) && slices.Equal(a.LatencySamples, b.LatencySamples)
}

func probeEqual(a, b contract.ProbeStatus) bool {
	x, y := a.Result, b.Result
	return a.CheckedAt == b.CheckedAt && x.OK == y.OK && x.LatencyMS == y.LatencyMS && x.Error == y.Error &&
		ptrEqual(x.IP, y.IP) && ptrEqual(x.STUN, y.STUN)
}

func ptrEqual[T comparable](a, b *T) bool { return a == b || (a != nil && b != nil && *a == *b) }

func (n *nodeCounters) restore(v nodeTotals) {
	n.upload.Store(v.UploadBytes)
	n.download.Store(v.DownloadBytes)
	n.udpSent.Store(v.UDPSentPackets)
	n.udpReceived.Store(v.UDPRecvPackets)
	n.tcpAttempts.Store(v.TCPAttempts)
	n.tcpConnected.Store(v.TCPConnections)
	n.udpAttempts.Store(v.UDPAttempts)
	n.udpConnected.Store(v.UDPSessions)
	n.pingAttempts.Store(v.PingAttempts)
	n.failures.Store(v.Failures)
	n.lastSuccess.Store(v.LastSuccessAt)
	n.lastFailure.Store(v.LastFailureAt)
	n.lastUsed.Store(v.LastUsedAt)
	n.mu.Lock()
	n.selectionHealth = nil
	n.lastError = v.LastError
	n.probes = maps.Clone(v.Probes)
	n.tcpHealth, n.udpHealth = cloneHealth(v.TCPHealth), cloneHealth(v.UDPHealth)
	n.throughput, n.uploadThroughput = v.Throughput, v.UploadThroughput
	n.throughputHistory = slices.Clone(v.ThroughputHistory)
	n.mu.Unlock()
}

func (n *nodeCounters) success() {
	now := time.Now().UnixNano()
	n.lastSuccess.Store(now)
	n.lastUsed.Store(now)
}

func (n *nodeCounters) failure(err error) {
	if neutralHealthError(err) {
		return
	}
	now := time.Now().UnixNano()
	n.failures.Add(1)
	n.lastFailure.Store(now)
	n.lastUsed.Store(now)
	msg := err.Error()
	if len(msg) > 512 {
		msg = msg[:512]
	}
	n.mu.Lock()
	n.lastError = msg
	n.mu.Unlock()
}

// Ignore ordinary session termination and idle deadlines. Unexpected I/O
// failures matter for lazy-handshake proxy implementations.
func (n *nodeCounters) ioError(err error) {
	if err == nil || errors.Is(err, context.DeadlineExceeded) || neutralHealthError(err) {
		return
	}

	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return
	}
	n.failure(err)
}

func (n *nodeCounters) probe(kind string, result contract.LatencyResponse, err error) {
	n.recordProbe(kind, result, err, 0, false)
}
func (n *nodeCounters) probeAtGeneration(kind string, result contract.LatencyResponse, err error, epoch uint64) {
	n.recordProbe(kind, result, err, epoch, true)
}
func (n *nodeCounters) recordProbe(kind string, result contract.LatencyResponse, err error, epoch uint64, check bool) {
	if kind == "" {
		kind = "tcp"
	}
	if err != nil {
		result.OK = false
		result.Error = err.Error()
	}
	if !result.OK && result.Error == "" {
		result.Error = "probe did not succeed"
	}
	if len(result.Error) > 512 {
		result.Error = result.Error[:512]
	}
	n.mu.Lock()
	if check && n.generation.Load() != epoch {
		n.mu.Unlock()
		return
	}
	if n.probes == nil {
		n.probes = make(map[string]contract.ProbeStatus)
	}
	n.probes[kind] = contract.ProbeStatus{CheckedAt: time.Now().Unix(), Result: result}
	remoteFailure := !result.OK && (err == nil || healthFailure(err))
	if remoteFailure {
		n.lastError = result.Error
	}
	n.mu.Unlock()
	if remoteFailure {
		n.lastFailure.Store(time.Now().UnixNano())
	} else if result.OK {
		n.success()
	}
}

func (n *nodeCounters) status(id string) contract.RuntimeStatus {
	v := n.snapshot()
	state := "unknown"
	now := time.Now().UnixNano()
	if v.LastFailureAt > v.LastSuccessAt && now-v.LastFailureAt <= recentNodeObservation.Nanoseconds() {
		state = "degraded"
	} else if v.LastSuccessAt > 0 && v.LastSuccessAt >= v.LastFailureAt && now-v.LastSuccessAt <= recentNodeObservation.Nanoseconds() {
		state = "healthy"
	}
	return contract.RuntimeStatus{
		TrafficWindow: n.freshTrafficWindow(now / int64(time.Millisecond)), RecentTCPDials: recentTCPDials(v.TCPHealth, now/int64(time.Millisecond)),
		TCPHealth: v.TCPHealth, UDPHealth: v.UDPHealth, Throughput: v.Throughput, UploadThroughput: v.UploadThroughput, ThroughputHistory: v.ThroughputHistory,
		ID: id, State: state, UploadBytes: strconv.FormatUint(v.UploadBytes, 10),
		DownloadBytes:  strconv.FormatUint(v.DownloadBytes, 10),
		UploadBps:      strconv.FormatUint(n.uploadBps.Load(), 10),
		DownloadBps:    strconv.FormatUint(n.downloadBps.Load(), 10),
		UDPSentPackets: strconv.FormatUint(v.UDPSentPackets, 10),
		UDPRecvPackets: strconv.FormatUint(v.UDPRecvPackets, 10),
		TCPAttempts:    strconv.FormatUint(v.TCPAttempts, 10),
		TCPConnections: strconv.FormatUint(v.TCPConnections, 10),
		UDPAttempts:    strconv.FormatUint(v.UDPAttempts, 10),
		UDPSessions:    strconv.FormatUint(v.UDPSessions, 10),
		PingAttempts:   strconv.FormatUint(v.PingAttempts, 10),
		Failures:       strconv.FormatUint(v.Failures, 10),
		ActiveTCP:      n.activeTCP.Load(), ActiveUDP: n.activeUDP.Load(),
		LastSuccessAt: v.LastSuccessAt / int64(time.Second), LastFailureAt: v.LastFailureAt / int64(time.Second),
		LastUsedAt: v.LastUsedAt / int64(time.Second), LastError: v.LastError, Probes: v.Probes,
	}
}

// nodeObserver serializes database flushes with deletes, but never holds this
// lock in a packet or stream Read/Write operation.
type nodeObserver struct {
	nextGeneration atomic.Uint64
	db             *sqldb.DB
	mu             sync.Mutex
	nodes          map[string]*nodeCounters
	saved          map[string]nodeTotals
	lastRates      map[string][2]uint64
	lastSample     time.Time
	stop           chan struct{}
	done           chan struct{}
}

func newNodeObserver(ctx context.Context, db *sqldb.DB) (*nodeObserver, error) {
	o := &nodeObserver{db: db, nodes: make(map[string]*nodeCounters), saved: make(map[string]nodeTotals), lastRates: make(map[string][2]uint64), lastSample: time.Now(), stop: make(chan struct{}), done: make(chan struct{})}
	rows, err := db.Read().QueryContext(ctx, `SELECT node_id, data_json FROM node_runtime_stats`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, raw string
		if err = rows.Scan(&id, &raw); err != nil {
			break
		}
		var v nodeTotals
		if err = json.Unmarshal([]byte(raw), &v); err != nil {
			break
		}
		n := new(nodeCounters)
		n.restore(v)
		o.nodes[id] = n
		o.saved[id] = v
		o.lastRates[id] = [2]uint64{v.UploadBytes, v.DownloadBytes}
	}
	if err == nil {
		err = rows.Err()
	}
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	go o.run()
	return o, nil
}

func (o *nodeObserver) run() {
	defer close(o.done)
	ticker := time.NewTicker(nodeMetricsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-o.stop:
			return
		case <-ticker.C:
			if err := o.flush(context.Background()); err != nil {
				log.Warn("persist outbound observability failed", "err", err)
			}
		}
	}
}

func (o *nodeObserver) counter(id string) *nodeCounters {
	o.mu.Lock()
	defer o.mu.Unlock()
	if n := o.nodes[id]; n != nil {
		return n
	}
	n := new(nodeCounters)
	n.generation.Store(o.nextGeneration.Add(1))
	o.nodes[id] = n
	return n
}

func (o *nodeObserver) status(id string) contract.RuntimeStatus {
	o.mu.Lock()
	n := o.nodes[id]
	o.mu.Unlock()
	if n == nil {
		return contract.RuntimeStatus{TCPHealth: contract.ChannelHealth{State: "unknown"}, UDPHealth: contract.ChannelHealth{State: "unknown"}, ID: id, State: "unknown", UploadBytes: "0", DownloadBytes: "0", UploadBps: "0", DownloadBps: "0", UDPSentPackets: "0", UDPRecvPackets: "0", TCPAttempts: "0", TCPConnections: "0", UDPAttempts: "0", UDPSessions: "0", PingAttempts: "0", Failures: "0"}
	}
	return n.status(id)
}

func (o *nodeObserver) flush(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.flushLocked(ctx)
}
func (o *nodeObserver) flushLocked(ctx context.Context) error {
	if o.db == nil {
		return nil
	}
	changed := make(map[string]nodeTotals)
	nowSample := time.Now()
	previousSample := o.lastSample
	elapsed := nowSample.Sub(previousSample).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	o.lastSample = nowSample
	for id, n := range o.nodes {
		// Idle nodes are the common case: compare in place and clone histories
		// and probes only for nodes that actually need persisting.
		traffic := nodeTotals{UploadBytes: n.upload.Load(), DownloadBytes: n.download.Load()}
		last := o.lastRates[id]
		n.sampleTraffic(previousSample, nowSample, last, traffic)
		if traffic.UploadBytes >= last[0] {
			n.uploadBps.Store(uint64(float64(traffic.UploadBytes-last[0]) / elapsed))
		}
		if traffic.DownloadBytes >= last[1] {
			n.downloadBps.Store(uint64(float64(traffic.DownloadBytes-last[1]) / elapsed))
		}
		o.lastRates[id] = [2]uint64{traffic.UploadBytes, traffic.DownloadBytes}
		saved, ok := o.saved[id]
		if ok && n.unchangedSince(&saved, traffic.UploadBytes, traffic.DownloadBytes, nowSample) {
			continue
		}
		if v := n.snapshot(); !ok || !saved.equal(&v) {
			changed[id] = v
		}
	}
	if len(changed) == 0 {
		return nil
	}
	tx, err := o.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO node_runtime_stats(node_id,data_json,updated_at)
		SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM nodes_v2 WHERE id=?)
		ON CONFLICT(node_id) DO UPDATE SET data_json=excluded.data_json,updated_at=excluded.updated_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	now := time.Now().Unix()
	// SQLite copies bound TEXT, so one encoding buffer serves every node.
	var data bytes.Buffer
	for id, v := range changed {
		data.Reset()
		if er := json.MarshalWrite(&data, v); er != nil {
			return er
		}
		encoded := bytes.TrimRight(data.Bytes(), "\n")
		if _, er := stmt.ExecContext(ctx, id, unsafe.String(unsafe.SliceData(encoded), len(encoded)), now, id); er != nil {
			return er
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	maps.Copy(o.saved, changed)
	return nil
}

func (o *nodeObserver) delete(ctx context.Context, id string, fn func() error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := fn(); err != nil {
		return err
	}
	delete(o.nodes, id)
	delete(o.saved, id)
	delete(o.lastRates, id)
	return nil
}
func (o *nodeObserver) prune(ctx context.Context, existing map[string]bool) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for id := range o.nodes {
		if !existing[id] {
			delete(o.nodes, id)
			delete(o.saved, id)
			delete(o.lastRates, id)
		}
	}
	_, err := o.db.Write().ExecContext(ctx, `DELETE FROM node_runtime_stats WHERE node_id NOT IN(SELECT id FROM nodes_v2)`)
	return err
}
func (o *nodeObserver) close() error {
	close(o.stop)
	<-o.done
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return o.flush(ctx)
}

// observedProxy measures logical payload at the requested node boundary.
// A nested Set records both logical use and underlying hop use. These are
// separate per-node views and must never be summed into global traffic.
type observedProxy struct {
	epoch uint64
	netapi.Proxy
	c *nodeCounters
}

// Preserve the optional IP family contract when a node is instrumented.
func (p *observedProxy) IPVersion() contract.IPVersion {
	if provider, ok := p.Proxy.(interface{ IPVersion() contract.IPVersion }); ok {
		return provider.IPVersion()
	}
	return contract.IPVersionAuto
}

func (p *observedProxy) Conn(ctx context.Context, a netapi.Address) (net.Conn, error) {
	return p.conn(ctx, a, false)
}
func (p *observedProxy) conn(ctx context.Context, a netapi.Address, healthProbe bool) (net.Conn, error) {
	p.c.tcpAttempts.Add(1)
	p.c.lastUsed.Store(time.Now().UnixNano())
	start := time.Now()
	conn, err := p.Proxy.Conn(ctx, a)
	if err != nil {
		p.c.failure(err)
		if !healthProbe {
			p.recordEvidence(true, contract.HealthSample{At: time.Now().UnixMilli(), Kind: "connect", OK: false}, err)
		}
		return nil, err
	}
	if !healthProbe {
		p.recordEvidence(true, contract.HealthSample{At: time.Now().UnixMilli(), Kind: "connect", OK: true, RTTMS: float64(time.Since(start)) / float64(time.Millisecond)}, nil)
	}
	p.c.tcpConnected.Add(1)
	p.c.activeTCP.Add(1)
	p.c.success()
	w := &observedConn{Conn: conn, c: p.c, epoch: p.epoch, healthProbe: healthProbe}
	if b, ok := conn.(netapi.BufferReader); ok {
		return &observedBufferedConn{observedConn: w, reader: b}, nil
	}
	return w, nil
}
func (p *observedProxy) PacketConn(ctx context.Context, a netapi.Address) (net.PacketConn, error) {
	return p.packetConn(ctx, a, false)
}
func (p *observedProxy) packetConn(ctx context.Context, a netapi.Address, healthProbe bool) (net.PacketConn, error) {
	p.c.udpAttempts.Add(1)
	p.c.lastUsed.Store(time.Now().UnixNano())
	conn, err := p.Proxy.PacketConn(ctx, a)
	if err != nil {
		p.c.failure(err)
		if !healthProbe {
			p.recordEvidence(false, contract.HealthSample{Kind: "session", OK: false}, err)
		}
		return nil, err
	}
	p.c.udpConnected.Add(1)
	p.c.activeUDP.Add(1)
	return &observedPacketConn{PacketConn: conn, c: p.c, epoch: p.epoch, healthProbe: healthProbe}, nil
}
func (p *observedProxy) Ping(ctx context.Context, a netapi.Address) (uint64, error) {
	p.c.pingAttempts.Add(1)
	v, err := p.Proxy.Ping(ctx, a)
	if err != nil {
		p.c.failure(err)
	} else {
		p.c.success()
	}
	return v, err
}

type observedConn struct {
	epoch uint64
	net.Conn
	c                *nodeCounters
	once             sync.Once
	failureEvidence  sync.Once
	responseEvidence sync.Once
	healthProbe      bool
}

func (c *observedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.c.download.Add(uint64(n))
		c.responseEvidence.Do(func() { c.recordEvidence(true, contract.HealthSample{Kind: "response", OK: true}, nil) })
	}
	c.c.ioError(err)
	c.recordIO(err)
	return n, err
}
func (c *observedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.c.upload.Add(uint64(n))
	}
	c.c.ioError(err)
	c.recordIO(err)
	return n, err
}
func (c *observedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.c.activeTCP.Add(-1) })
	return err
}

// Keep transport half-close available through observability. Relay needs to
// forward a FIN without closing the opposite direction of a QUIC/TCP stream.
func (c *observedConn) CloseRead() error {
	if conn, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return conn.CloseRead()
	}
	return errors.ErrUnsupported
}

func (c *observedConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return errors.ErrUnsupported
}

type observedBufferedConn struct {
	*observedConn
	reader netapi.BufferReader
}

func (c *observedBufferedConn) ReadWithBuffer(f func() []byte) ([]byte, error) {
	b, err := c.reader.ReadWithBuffer(f)
	if len(b) > 0 {
		c.c.download.Add(uint64(len(b)))
	}
	c.c.ioError(err)
	c.recordIO(err)
	if len(b) > 0 {
		c.responseEvidence.Do(func() { c.recordEvidence(true, contract.HealthSample{Kind: "response", OK: true}, nil) })
	}
	return b, err
}

type observedPacketConn struct {
	epoch           uint64
	failureEvidence sync.Once
	evidence        sync.Once
	net.PacketConn
	c           *nodeCounters
	once        sync.Once
	healthProbe bool
}

func (c *observedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	if n > 0 || (err == nil && a != nil) {
		c.c.download.Add(uint64(n))
		c.c.udpReceived.Add(1)
		c.evidence.Do(func() {
			c.recordEvidence(false, contract.HealthSample{At: time.Now().UnixMilli(), Kind: "reply", OK: true}, nil)
		})
	}
	c.c.ioError(err)
	if circuitIOFailure(err) {
		c.failureEvidence.Do(func() { c.recordEvidence(false, contract.HealthSample{Kind: "io", OK: false}, err) })
	}
	return n, a, err
}
func (c *observedPacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, a)
	if n > 0 || err == nil {
		c.c.upload.Add(uint64(n))
		c.c.udpSent.Add(1)
	}
	if err != nil {
		c.recordWriteError(err)
	}
	return n, err
}
func (c *observedPacketConn) WriteToContext(ctx context.Context, b []byte, a net.Addr) (int, error) {
	var n int
	var err error
	if writer, ok := c.PacketConn.(netapi.ContextPacketWriter); ok {
		n, err = writer.WriteToContext(ctx, b, a)
	} else {
		n, err = c.PacketConn.WriteTo(b, a)
	}
	if n > 0 || err == nil {
		c.c.upload.Add(uint64(n))
		c.c.udpSent.Add(1)
	}
	if err != nil {
		c.recordWriteError(err)
	}
	return n, err
}
func (c *observedPacketConn) recordWriteError(err error) {
	c.c.ioError(err)
	if circuitIOFailure(err) {
		c.failureEvidence.Do(func() { c.recordEvidence(false, contract.HealthSample{Kind: "io", OK: false}, err) })
	}
}
func (c *observedPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(func() { c.c.activeUDP.Add(-1) })
	return err
}

var _ net.Conn = (*observedConn)(nil)
var _ net.PacketConn = (*observedPacketConn)(nil)
var _ netapi.BufferReader = (*observedBufferedConn)(nil)

func (c *observedConn) recordIO(err error) {
	if circuitIOFailure(err) {
		c.failureEvidence.Do(func() { c.recordEvidence(true, contract.HealthSample{Kind: "io", OK: false}, err) })
	}
}

func (p *observedProxy) recordEvidence(tcp bool, v contract.HealthSample, err error) {
	p.c.remoteEvidenceAtGeneration(tcp, v, err, p.epoch)
}
func (c *observedConn) recordEvidence(tcp bool, v contract.HealthSample, err error) {
	if c.healthProbe {
		return
	}
	c.c.remoteEvidenceAtGeneration(tcp, v, err, c.epoch)
}
func (c *observedPacketConn) recordEvidence(tcp bool, v contract.HealthSample, err error) {
	if c.healthProbe {
		return
	}
	c.c.remoteEvidenceAtGeneration(tcp, v, err, c.epoch)
}
