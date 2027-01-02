package nat

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	"github.com/Asutorufa/yuhaiin/pkg/metrics"
	"github.com/Asutorufa/yuhaiin/pkg/net/admission"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/trafficcontrol"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
)

var (
	MaxSegmentSize = pool.MaxSegmentSize
)

func udpIdleTimeout() time.Duration {
	return configuration.UDPIdleTimeout.Load()
}

// authenticatedSourceKey separates sources that share an address but belong
// to different credentials, inbounds or isolated network namespaces.
type authenticatedSourceKey struct {
	credentialID, inboundID string
	scope                   netapi.ProcessDumper
	source                  uint64
}

// sourceKey selects a source and the map that holds it.
type sourceKey struct {
	authenticatedSourceKey
	authenticated bool
}

type Table struct {
	access               netapi.TrafficAccess
	authenticatedSources syncmap.SyncMap[authenticatedSourceKey, *SourceControl]
	dialer               netapi.Proxy
	sniffer              netapi.PacketSniffer

	cleanerWake    chan struct{}
	sourceControl  syncmap.SyncMap[uint64, *SourceControl]
	trafficControl trafficcontrol.PolicyResolver
	budget         trafficcontrol.Budget
	closed         atomic.Bool
	mu             sync.RWMutex // Serializes queue admission with Close.
	stop           chan struct{}
	done           chan struct{}
	closeOnce      sync.Once
	// retiring waits for controls that the cleaner removed.
	retiring sync.WaitGroup
}

var ErrNATSessionLimit = errors.New("udp nat: session limit")

// SetTrafficAccess is called during ingress construction, before packet
// admission starts. Runtime updates publish through this same capability.
func (t *Table) SetTrafficAccess(access netapi.TrafficAccess) { t.access = access }

// SetTrafficControl injects the optional server-owned controller during ingress
// construction, before any packets or resource queries are admitted.
func (t *Table) SetTrafficControl(control trafficcontrol.PolicyResolver, budget trafficcontrol.Budget) {
	t.trafficControl = control
	if budget != nil {
		t.budget = budget
	}
}

// ResourceStats exposes live NAT sessions and charged queue bytes.
func (t *Table) ResourceStats() admission.Counters { return t.budget.Snapshot() }

func NewTable(sniffer netapi.PacketSniffer, dialer netapi.Proxy) *Table {
	return NewTableWithControl(sniffer, dialer, trafficcontrol.NewDatagramBudget(nil), nil)
}

// NewTableWithControl injects engine-owned policy and resource capabilities.
// The source/migration key and outbound socket remain owned by NAT.
func NewTableWithControl(sniffer netapi.PacketSniffer, dialer netapi.Proxy, budget trafficcontrol.Budget, policies trafficcontrol.PolicyResolver) *Table {
	if budget == nil {
		budget = trafficcontrol.UnlimitedBudget()
	}
	t := &Table{
		dialer:         dialer,
		sniffer:        sniffer,
		cleanerWake:    make(chan struct{}, 1),
		budget:         budget,
		trafficControl: policies,
		stop:           make(chan struct{}),
		done:           make(chan struct{}),
	}

	go t.runCleaner(udpIdleTimeout)

	return t
}

// Suspend cleanup while the NAT table is empty. Only publishing a new source
// starts the timer; existing sources do not signal it on each packet.
func (t *Table) runCleaner(interval func() time.Duration) {
	defer close(t.done)
	var timer *time.Timer
	var timerC <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	arm := func() {
		if timer == nil {
			timer = time.NewTimer(interval())
		} else {
			timer.Reset(interval())
		}
		timerC = timer.C
	}
	for {
		select {
		case <-t.stop:
			return
		case <-t.cleanerWake:
			if timerC == nil {
				arm()
			}
		case <-timerC:
			timerC = nil
			idleTimeout := interval()
			for k, v := range t.sourceControl.Range {
				if v.retireIdle(idleTimeout) && t.sourceControl.CompareAndDelete(k, v) {
					t.retire(v)
				}
			}
			for k, v := range t.authenticatedSources.Range {
				if (!v.identityValid() || v.retireIdle(idleTimeout)) && t.authenticatedSources.CompareAndDelete(k, v) {
					t.retire(v)
				}
			}
			for range t.authenticatedSources.RangeValues {
				arm()
				break
			}
			for range t.sourceControl.RangeValues {
				arm()
				break
			}
		}
	}
}

func (u *Table) Write(ctx context.Context, pkt *netapi.Packet) error {
	metrics.Counter.AddSendUDPPacket()
	metrics.Counter.AddSendUDPPacketSize(len(pkt.GetPayload()))

	if u.closed.Load() {
		return fmt.Errorf("udp nat table: %w", net.ErrClosed)
	}

	if !pkt.Identity.Valid() {
		return context.Canceled
	}
	key, err := u.sourceKey(pkt)
	if err != nil {
		return err
	}
	for {
		if !pkt.Identity.Valid() {
			return context.Canceled
		}
		r, err := u.admit(ctx, pkt, key)
		if err != nil || r == nil {
			return err
		}
		// Cleanup can retire a control between lookup and admission. Retry the
		// same source mapping; never add the destination to the full-cone key.
		u.removeSource(key, r)
		// Join the retired owner before reserving its replacement. Its worker
		// returns the session lease even when the cleaner loses map deletion.
		// This can wait for network I/O, so it must not hold u.mu.
		_ = r.Close()
	}
}

// retire stops a removed control without waiting for its network I/O, which
// would delay the cleanup of all others.
func (u *Table) retire(source *SourceControl) {
	source.close()
	u.retiring.Go(func() { _ = source.Close() })
}

func (u *Table) sourceKey(pkt *netapi.Packet) (sourceKey, error) {
	source := pkt.MigrateID
	if source == 0 {
		var err error
		if source, err = netapi.SysAddrComparable(pkt.Src()); err != nil {
			return sourceKey{}, fmt.Errorf("parse src addr failed: %w", err)
		}
	}
	if pkt.Identity == nil && u.access == nil && pkt.ProcessScope == nil {
		return sourceKey{authenticatedSourceKey{source: source}, false}, nil
	}
	credential := ""
	if pkt.Identity != nil {
		credential = pkt.Identity.CredentialID
	}
	return sourceKey{authenticatedSourceKey{credential, pkt.InboundID(), pkt.ProcessScope, source}, true}, nil
}

func (u *Table) removeSource(key sourceKey, source *SourceControl) {
	if key.authenticated {
		u.authenticatedSources.CompareAndDelete(key.authenticatedSourceKey, source)
	} else {
		u.sourceControl.CompareAndDelete(key.source, source)
	}
}

func (u *Table) loadSource(key sourceKey) (*SourceControl, bool) {
	if key.authenticated {
		return u.authenticatedSources.Load(key.authenticatedSourceKey)
	}
	return u.sourceControl.Load(key.source)
}

func (u *Table) loadOrCreateSource(key sourceKey, pkt *netapi.Packet) (*SourceControl, error) {
	create := func() (*SourceControl, error) { return u.newSource(pkt) }
	var r *SourceControl
	var loaded bool
	var err error
	if key.authenticated {
		r, loaded, err = u.authenticatedSources.LoadOrCreate(key.authenticatedSourceKey, create)
	} else {
		r, loaded, err = u.sourceControl.LoadOrCreate(key.source, create)
	}
	if err != nil {
		return nil, err
	}
	if !loaded {
		select {
		case u.cleanerWake <- struct{}{}:
		default:
		}
	}
	return r, nil
}

func (u *Table) newSource(pkt *netapi.Packet) (*SourceControl, error) {
	var resources *trafficcontrol.ResourceSession
	if identity := pkt.Identity; identity != nil {
		var ok bool
		resources, ok = trafficcontrol.AcquireIdentityResources(u.trafficControl, identity.UserID, identity.CredentialID, true)
		if !ok {
			return nil, ErrNATSessionLimit
		}
	}
	lease, ok := u.budget.AcquireSession()
	if !ok {
		resources.Release()
		return nil, ErrNATSessionLimit
	}
	if resources != nil {
		lease = admission.Attach(lease, resources)
	}
	source, err := newSourceChanWithAccess(u.sniffer, u.dialer, lease, u.budget, u.trafficControl, u.access, netapi.TrafficSubject{Identity: pkt.Identity, InboundID: pkt.InboundID(), External: true})
	if err != nil {
		return nil, err
	}
	if pkt.Identity != nil {
		source.bindIdentity(pkt.Identity)
	}
	return source, nil
}

// admit queues pkt on its source while excluding Close. A non-nil source has
// already retired: the caller removes it and retries.
func (u *Table) admit(ctx context.Context, pkt *netapi.Packet, key sourceKey) (*SourceControl, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.closed.Load() {
		return nil, fmt.Errorf("udp nat table: %w", net.ErrClosed)
	}
	r, ok := u.loadSource(key)
	if !ok {
		var err error
		if r, err = u.loadOrCreateSource(key, pkt); err != nil {
			return nil, err
		}
	}
	err := r.WritePacket(ctx, pkt)
	if !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return nil, err
	}
	return r, nil
}

func (u *Table) Close() error {
	u.closeOnce.Do(func() {
		u.mu.Lock()
		u.closed.Store(true)
		close(u.stop)
		var controls []*SourceControl
		for v := range u.sourceControl.RangeValues {
			controls = append(controls, v)
		}
		u.sourceControl.Clear()
		for source := range u.authenticatedSources.RangeValues {
			controls = append(controls, source)
		}
		u.authenticatedSources.Clear()
		u.mu.Unlock()
		// No writer can publish another control after the snapshot above.
		// Wait outside mu because closing a control may interrupt network I/O.
		for _, v := range controls {
			v.close()
		}
		for _, v := range controls {
			_ = v.Close()
		}
		<-u.done
		u.retiring.Wait()
	})
	return nil
}
