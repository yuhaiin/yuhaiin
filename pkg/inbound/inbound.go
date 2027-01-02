package inbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/metrics"
	"github.com/Asutorufa/yuhaiin/pkg/net/fq"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/processnet"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxyauth"
	"github.com/Asutorufa/yuhaiin/pkg/net/trafficcontrol"
	"github.com/Asutorufa/yuhaiin/pkg/net/trafficcontrol/quota"
	"github.com/Asutorufa/yuhaiin/pkg/statistics"
	"github.com/Asutorufa/yuhaiin/pkg/utils/set"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
)

var errIdentityInvalid = errors.New("traffic identity is no longer valid")

type entry struct {
	contractConfig *contract.Inbound
	server         netapi.Accepter
	counters       *ingressCounters
}

var _ netapi.Handler = (*Inbound)(nil)

type Inbound struct {
	access              netapi.TrafficAccess
	trafficPolicyReady  atomic.Bool
	authentication      proxyauth.Provider
	hostLoopbackDialer  processnet.HostLoopbackDialer
	usage               *statistics.UserUsage
	states              map[string]runtimeState
	eventID             uint64
	statisticsStore     IngressStatisticsStore
	statisticsLastSaved map[string]contract.IngressTotals
	countersByID        map[string]*ingressCounters
	statisticsDone      chan struct{}
	fakeIPSource        FakeIPRangeSource
	fakeIPRanges        [2]netip.Prefix
	unsubscribeFakeIP   func()
	sysnet              SystemNetwork
	attached            map[netapi.Accepter]string
	closed              bool
	pendingRouteCleanup []netapi.Accepter
	ctx                 context.Context

	dnsHandler  netapi.DNSAgent
	dnsObserver netapi.DNSObserver

	handler *handler

	close context.CancelFunc

	// udpChannel queues DNS requests; other packets go to the nat table, which
	// has its own queues.
	udpChannel chan *netapi.Packet

	interfaces *set.Set[string]

	store syncmap.SyncMap[string, entry]

	mu sync.RWMutex

	interfacesLock sync.RWMutex

	hijackDNS atomic.Bool
	fakeip    atomic.Bool
}

// SetTrafficControl atomically activates validated policies for established
// and new streams and later UDP datagrams without rebuilding listeners.
func (l *Inbound) SetTrafficControl(config trafficcontrol.Config) error {
	if err := l.handler.control.Apply(config); err != nil {
		return err
	}
	l.trafficPolicyReady.Store(true)
	return nil
}
func (l *Inbound) ProbePolicyReady() bool { return l.trafficPolicyReady.Load() }
func (l *Inbound) TrafficControl() trafficcontrol.Config {
	return l.handler.control.Config()
}
func (l *Inbound) TrafficControlStatus() trafficcontrol.Status {
	status := l.handler.control.Status()
	for id, entry := range l.store.Range {
		if reporter, ok := entry.server.(fq.QueueReporter); ok {
			if counters, supported := reporter.TrafficControlQueue(); supported && !status.AddQueue(id, counters) {
				break
			}
		}
	}
	return status
}

// TCPStackState identifies a live lightweight stack independently of its flows.
type TCPStackState struct {
	InboundID string
	Snapshot  lightweight.StackDiagnostics
}

// TCPStackDiagnostics is intentionally on-demand and bounded. Stacks without
// a diagnostic reporter are skipped instead of claiming they have zero errors.
func (l *Inbound) TCPStackDiagnostics(limit int) []TCPStackState {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return nil
	}
	var states []TCPStackState
	for id, entry := range l.store.Range {
		if reporter, ok := entry.server.(interface {
			StackDiagnostic(int) lightweight.StackDiagnostics
		}); ok {
			states = append(states, TCPStackState{InboundID: id, Snapshot: reporter.StackDiagnostic(limit)})
			if len(states) == 16 {
				break
			}
		}
	}
	return states
}

type Option func(*Inbound)

func WithAuthentication(provider proxyauth.Provider) Option {
	return func(l *Inbound) { l.authentication = provider }
}

// WithHostLoopbackDialer opens the host side of SSH host loopback
// forwarding, normally through connection accounting.
func WithHostLoopbackDialer(dialer processnet.HostLoopbackDialer) Option {
	return func(l *Inbound) { l.hostLoopbackDialer = dialer }
}

func WithTrafficAccess(access netapi.TrafficAccess) Option {
	return func(l *Inbound) {
		l.access = access
		l.handler.table.SetTrafficAccess(access)
	}
}

func WithTrafficControl(control *trafficcontrol.Controller) Option {
	return func(l *Inbound) {
		if control == nil || control == l.handler.control {
			return
		}
		l.handler.control.Close()
		l.handler.control = control
		l.handler.table.SetTrafficControl(control, control.DatagramBudget())
	}
}

// WithInterceptor installs one optional hook shared by every TCP inbound.
// UDP and disabled installations keep the existing forwarding path.
func WithInterceptor(i interface {
	Intercept(*netapi.Context, *netapi.StreamMeta) bool
}) Option {
	return func(l *Inbound) { l.handler.interceptor = i }
}

// FakeIPRangeSource publishes the active pools rather than persisted settings.
type FakeIPRangeSource interface {
	SubscribeFakeIPRanges(func([2]netip.Prefix) error) (func(), error)
}

func WithFakeIPRangeSource(source FakeIPRangeSource) Option {
	return func(l *Inbound) { l.fakeIPSource = source }
}

// UpdateFakeIPRanges keeps the runtime snapshot and updates active TUN routes
// without modifying the stored inbound configuration or rebuilding listeners.
func (l *Inbound) UpdateFakeIPRanges(ranges [2]netip.Prefix) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.fakeIPRanges = ranges
	result := l.retryRouteCleanup()
	for key, entry := range l.store.Range {
		config := entry.contractConfig
		if config == nil || config.Protocol.Tun == nil || !config.Protocol.Tun.AutoFakeIPRoute {
			continue
		}
		if _, ok := l.attached[entry.server]; ok {
			// Desktop TUN: its FakeIP routes are required routes of the manager.
			if _, desktop := entry.server.(tunLinker); desktop {
				l.attachTun(key, *config, entry.server)
				continue
			}
		}
		if updater, ok := entry.server.(interface{ UpdateFakeIPRanges([2]netip.Prefix) error }); ok {
			if err := updater.UpdateFakeIPRanges(ranges); err != nil {
				err = fmt.Errorf("update FakeIP routes for TUN %q: %w", config.Name, err)
				log.Error("update TUN FakeIP routes failed", "err", err)
				result = errors.Join(result, err)
			}
		}
	}
	return result
}

// Keep failed TUN cleanup reachable after its inbound is removed so subsequent
// saves, range notifications, and repeated Close can retry it.
func (l *Inbound) closeServer(server netapi.Accepter) error {
	// Routes towards a TUN are removed while its interface still exists.
	l.detachTun(server)
	err := server.Close()
	if err != nil {
		if _, ok := server.(interface{ UpdateFakeIPRanges([2]netip.Prefix) error }); ok {
			l.pendingRouteCleanup = append(l.pendingRouteCleanup, server)
		}
	}
	return err
}

func (l *Inbound) retryRouteCleanup() error {
	pending := l.pendingRouteCleanup
	l.pendingRouteCleanup = nil
	var result error
	for _, server := range pending {
		result = errors.Join(result, l.closeServer(server))
	}
	return result
}

func WithDNSAgent(dnsHandler netapi.DNSAgent) Option {
	return func(l *Inbound) {
		l.dnsHandler = dnsHandler
	}
}

// WithDNSObserver records the history of hijacked DNS requests, including
// those rejected before they reach the DNS agent.
func WithDNSObserver(observer netapi.DNSObserver) Option {
	return func(l *Inbound) { l.dnsObserver = observer }
}

// beginDNSTrace returns nil while DNS history is disabled.
func (l *Inbound) beginDNSTrace(transport string, source net.Addr, identity *proxyauth.Identity, inboundID, inboundName string) *netapi.DNSTrace {
	if l.dnsObserver == nil {
		return nil
	}
	trace := l.dnsObserver.BeginDNS(transport, netapi.DNSSourceHijack)
	if trace == nil {
		return nil
	}
	trace.SetClient(source)
	trace.SetInbound(inboundID, inboundName)
	if identity != nil {
		trace.SetIdentity(identity.UserID, identity.CredentialID, identity.GroupIDs)
	}
	return trace
}

// rejectDNSTrace finishes a request refused before the DNS agent saw it.
func rejectDNSTrace(trace *netapi.DNSTrace, payload []byte, stage, reason string, err error) {
	if trace == nil {
		return
	}
	if payload != nil {
		trace.SetRequestWire(payload)
	}
	trace.Fail(netapi.DNSOutcomeRejected, stage, reason, err)
	trace.Finish(err)
}

func NewInbound(dialer netapi.Proxy, opts ...Option) *Inbound {
	ctx, cancel := context.WithCancel(context.Background())

	l := &Inbound{
		handler:    NewHandler(dialer),
		ctx:        ctx,
		close:      cancel,
		interfaces: set.NewSet[string](),
		udpChannel: make(chan *netapi.Packet, configuration.UDPChannelBufferSize),
	}

	for _, opt := range opts {
		opt(l)
	}

	if l.fakeIPSource != nil {
		var err error
		l.unsubscribeFakeIP, err = l.fakeIPSource.SubscribeFakeIPRanges(l.UpdateFakeIPRanges)
		if err != nil {
			log.Error("subscribe TUN FakeIP routes failed", "err", err)
		}
	}

	l.hijackDNS.Store(true)
	l.fakeip.Store(true)

	go l.loopudp()

	return l
}

func (l *Inbound) shouldHijackDNS(port uint16) bool {
	return l.hijackDNS.Load() && port == 53
}

func (l *Inbound) HandleStream(meta *netapi.StreamMeta) {
	if !meta.Identity.Valid() {
		if l.dnsHandler != nil && (meta.DnsRequest || l.shouldHijackDNS(meta.Address.Port())) {
			rejectDNSTrace(l.beginDNSTrace("tcp", meta.Source, meta.Identity, meta.InboundID, meta.InboundName), nil, netapi.DNSStageAuthorization, "identity_invalid", errIdentityInvalid)
		}
		_ = meta.Src.Close()
		return
	}
	metrics.Counter.AddStreamRequest()
	store := netapi.WithContext(netapi.WithTrafficIdentity(l.ctx, meta.Identity))
	store.Source = meta.Source
	store.Destination = meta.Destination
	if meta.Inbound != nil {
		store.SetInbound(meta.Inbound)
	}
	store.SetInboundName(meta.InboundName)
	store.SetInboundID(meta.InboundID)
	store.SetProcessScope(meta.ProcessScope)

	if (!meta.DnsRequest && !l.shouldHijackDNS(meta.Address.Port())) || l.dnsHandler == nil {
		l.handler.Stream(store, meta)
		return
	}

	trace := l.beginDNSTrace("tcp", meta.Source, meta.Identity, meta.InboundID, meta.InboundName)
	lease, ok := l.handler.admitStream(store, meta.InboundID)
	if !ok {
		rejectDNSTrace(trace, nil, netapi.DNSStageTrafficControl, "stream_admission_limit", ErrStreamAdmissionLimit)
		_ = meta.Src.Close()
		return
	}
	defer lease.Release()
	meta.Src = trafficcontrol.WrapConn(store, meta.Src, func() trafficcontrol.Policy { return l.handler.resolvePolicy(store, meta.InboundID, "") })
	actual, err := netapi.PinTrafficDestination(store, l.access, meta.Address)
	if err != nil {
		rejectDNSTrace(trace, nil, netapi.DNSStageAuthorization, "traffic_access_denied", err)
		l.localDNSUsage(store, meta.Identity, stringerAddress(meta.Source), meta.Address, meta.InboundID, meta.InboundName, "tcp").Finish(err)
		_ = meta.Src.Close()
		return
	}
	authorized, err := netapi.BindTrafficConn(store, l.access, meta.Address, actual, meta.Src)
	if err != nil {
		rejectDNSTrace(trace, nil, netapi.DNSStageAuthorization, "traffic_access_denied", err)
		l.localDNSUsage(store, meta.Identity, stringerAddress(meta.Source), meta.Address, meta.InboundID, meta.InboundName, "tcp").Finish(err)
		_ = meta.Src.Close()
		return
	}
	defer authorized.Close()
	observation := l.localDNSUsage(store, meta.Identity, stringerAddress(meta.Source), meta.Address, meta.InboundID, meta.InboundName, "tcp")
	observed := observation.Conn(authorized)
	defer observed.Close()
	err = l.dnsHandler.DoStream(store, &netapi.DNSStreamRequest{
		Conn:        observed,
		Trace:       trace,
		ForceFakeIP: l.fakeip.Load(),
	})
	observation.Finish(err)
	if err != nil {
		log.Select(netapi.LogLevel(err)).Print("tcp server handle DnsHijacking", "msg", err,
			"src", meta.Source, "dst", meta.Address)
	}
}

func (l *Inbound) HandlePacket(packet *netapi.Packet) {
	metrics.Counter.AddPacketRequest()

	// The NAT table queues per source and is safe for concurrent use, so packets
	// enter it from the goroutine of their listener. That keeps the order of
	// each source without funneling every inbound through one goroutine. DNS
	// requests may wait for authorization and keep their own goroutine.
	if !l.isDNSPacket(packet) {
		if l.ctx.Err() == nil {
			l.handlePacket(packet)
		} else {
			packet.DecRef()
		}
		return
	}

	select {
	case l.udpChannel <- packet:
	case <-l.ctx.Done():
		packet.DecRef()
	}
}

func (l *Inbound) HandlePing(packet *netapi.PingMeta) {
	if !packet.Identity.Valid() {
		return
	}
	ctx, cancel := context.WithTimeout(l.ctx, time.Second*3)
	defer cancel()
	store := netapi.WithContext(netapi.WithTrafficIdentity(ctx, packet.Identity))
	store.Source = packet.Source
	store.Destination = packet.Destination
	store.SetInboundName(packet.InboundName)
	store.SetInboundID(packet.InboundID)
	store.ConnOptions().SetIsUdp(true)
	l.handler.Ping(store, packet)
}

func (l *Inbound) loopudp() {
	for {
		select {
		case <-l.ctx.Done():
			return
		case packet := <-l.udpChannel:
			l.handlePacket(packet)
		}
	}
}

func (l *Inbound) isDNSPacket(packet *netapi.Packet) bool {
	return l.dnsHandler != nil && (packet.IsDNSRequest() || l.shouldHijackDNS(packet.Dst().Port()))
}

func (l *Inbound) handlePacket(packet *netapi.Packet) {
	defer packet.DecRef()
	dnsRequest := l.isDNSPacket(packet)
	if !packet.Identity.Valid() {
		if dnsRequest {
			rejectDNSTrace(l.beginDNSTrace("udp", packet.Src(), packet.Identity, packet.InboundID(), packet.InboundName()), packet.GetPayload(), netapi.DNSStageAuthorization, "identity_invalid", errIdentityInvalid)
		}
		return
	}

	if !dnsRequest {
		// we only use [netapi.Context] at new PacketConn instead of every packet
		// so here just pass [l.ctx]
		l.handler.Packet(l.ctx, packet)
		return
	}
	trace := l.beginDNSTrace("udp", packet.Src(), packet.Identity, packet.InboundID(), packet.InboundName())

	store := netapi.WithContext(netapi.WithTrafficIdentity(l.ctx, packet.Identity))
	store.Source = packet.Src()
	store.SetInboundID(packet.InboundID()).SetInboundName(packet.InboundName()).SetProcessScope(packet.ProcessScope)
	var resourceLease *trafficcontrol.ResourceSession
	if identity := packet.Identity; identity != nil {
		var ok bool
		resourceLease, ok = l.handler.control.AcquireResourceSession(identity.UserID, identity.CredentialID, true)
		if !ok {
			rejectDNSTrace(trace, packet.GetPayload(), netapi.DNSStageTrafficControl, "resource_session_limit", ErrStreamAdmissionLimit)
			l.localDNSUsage(store, identity, stringerAddress(packet.Src()), packet.Dst(), packet.InboundID(), packet.InboundName(), "udp").Finish(ErrStreamAdmissionLimit)
			return
		}
	}
	actual, err := netapi.PinTrafficDestination(store, l.access, packet.Dst())
	if err != nil {
		rejectDNSTrace(trace, packet.GetPayload(), netapi.DNSStageAuthorization, "traffic_access_denied", err)
		resourceLease.Release()
		l.localDNSUsage(store, packet.Identity, stringerAddress(packet.Src()), packet.Dst(), packet.InboundID(), packet.InboundName(), "udp").Finish(err)
		return
	}
	ctx, release, err := netapi.AuthorizeTrafficRequest(store, l.access, packet.Dst(), actual)
	if err != nil {
		rejectDNSTrace(trace, packet.GetPayload(), netapi.DNSStageAuthorization, "traffic_access_denied", err)
		resourceLease.Release()
		l.localDNSUsage(store, packet.Identity, stringerAddress(packet.Src()), packet.Dst(), packet.InboundID(), packet.InboundName(), "udp").Finish(err)
		return
	}
	observation := l.localDNSUsage(store, packet.Identity, stringerAddress(packet.Src()), packet.Dst(), packet.InboundID(), packet.InboundName(), "udp")
	resolvePolicy := func() trafficcontrol.Policy { return l.handler.resolvePolicy(store, packet.InboundID(), "") }
	var uploadTicket quota.Reservation
	uploadMetered, err := resolvePolicy().ReserveDatagram(trafficcontrol.Upload, len(packet.GetPayload()), &uploadTicket)
	if err != nil {
		rejectDNSTrace(trace, packet.GetPayload(), netapi.DNSStageTrafficControl, "upload_quota", err)
		observation.Finish(err)
		resourceLease.Release()
		release()
		return
	}
	observation.AddUpload(len(packet.GetPayload()))
	dnsReq := &netapi.DNSRawRequest{
		Question: packet,
		WriteBack: func(b []byte) error {
			if err := ctx.Err(); err != nil {
				// ctx is the traffic authorization: it ends on revocation,
				// identity expiry or shutdown, never on a resolver timeout.
				trace.Fail(netapi.DNSOutcomeRejected, netapi.DNSStageAuthorization, "authorization_ended", err)
				return err
			}
			if session := netapi.TrafficAccessSessionFromContext(ctx); session != nil {
				if err := session.Authorize(packet.Dst(), actual); err != nil {
					trace.Fail(netapi.DNSOutcomeRejected, netapi.DNSStageAuthorization, "traffic_access_revoked", err)
					return err
				}
			}
			var ticket quota.Reservation
			metered, err := resolvePolicy().ReserveDatagram(trafficcontrol.Download, len(b), &ticket)
			if err != nil {
				trace.Fail(netapi.DNSOutcomeRejected, netapi.DNSStageTrafficControl, "download_quota", err)
				return err
			}
			n, err := packet.WriteBackContext(ctx, b, packet.Dst())
			if n < 0 || n > len(b) {
				n = 0
				err = errors.New("invalid DNS reply write count")
			}
			trace.AddSent(n)
			if metered {
				ticket.Commit(n)
			}
			observation.AddDownload(n)
			return err
		},
		Trace:       trace,
		ForceFakeIP: l.fakeip.Load(),
	}
	dnsReq.Done = func(err error) { observation.Finish(err); resourceLease.Release(); release() }

	if err := l.dnsHandler.DoDatagram(ctx, dnsReq); err != nil {
		if uploadMetered {
			uploadTicket.Commit(0)
		}
		observation.Finish(err)
		resourceLease.Release()
		release()
		log.Select(netapi.LogLevel(err)).Print("udp server handle DnsHijacking", "msg", err)
	} else if uploadMetered {
		uploadTicket.Commit(len(packet.GetPayload()))
	}
}

type ingressCounters struct {
	streams atomic.Uint64
	packets atomic.Uint64
	pings   atomic.Uint64
}

// ListenerSnapshot exposes cumulative ingress for the active listener's ID.
// Registration and past ingress do not establish current end-to-end forwarding.
func (l *Inbound) ListenerSnapshot(id string) (registered bool, streams, packets, pings uint64) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	entry, ok := l.store.Load(id)
	if l.closed || !ok || entry.server == nil {
		return false, 0, 0, 0
	}
	if entry.counters == nil {
		return true, 0, 0, 0
	}
	return true, entry.counters.streams.Load(), entry.counters.packets.Load(), entry.counters.pings.Load()
}

func (l *Inbound) Save(req contract.Inbound) (result error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return errors.New("inbound runtime is closed")
	}

	defer l.refreshInterfaces()

	key := req.ID
	if key == "" {
		key = req.Name
	}

	l.recordState(key, "starting", "")
	defer func() {
		state, message := "disabled", ""
		if result != nil {
			state, message = "failed", result.Error()
			if entry, ok := l.store.Load(key); ok && entry.server != nil {
				state = "degraded"
			}
		} else if req.Enabled {
			state = "running"
		}
		l.recordState(key, state, message)
	}()

	if err := l.retryRouteCleanup(); err != nil {
		return err
	}

	x, ok := l.store.Load(key)
	if ok {
		if x.contractConfig != nil && reflect.DeepEqual(*x.contractConfig, req) {
			if req.Protocol.Tun != nil && req.Protocol.Tun.AutoFakeIPRoute {
				if updater, ok := x.server.(interface{ UpdateFakeIPRanges([2]netip.Prefix) error }); ok {
					return updater.UpdateFakeIPRanges(l.fakeIPRanges)
				}
			}
			return nil
		}

		// A platform VPN rebuilds its interface in place (make before break)
		// instead of tearing the TUN down for every configuration change.
		if req.Enabled && x.server != nil {
			// Legacy route fields are migrated to System Network and ignored
			// here, so changing only them never rebuilds a TUN.
			if x.contractConfig != nil && reflect.DeepEqual(withoutLegacyRoutes(*x.contractConfig), withoutLegacyRoutes(req)) {
				l.store.Store(key, entry{contractConfig: &req, server: x.server, counters: x.counters})
				return nil
			}
			if r, ok := x.server.(inboundReconfigurer); ok {
				if handled, err := r.ReconfigureInbound(req); handled {
					if err == nil {
						l.store.Store(key, entry{contractConfig: &req, server: x.server, counters: x.counters})
					}
					return err
				}
			}
		}

		l.store.Delete(key)

		if err := l.closeServer(x.server); err != nil {
			l.handler.control.ForgetInbound(key)
			log.Error("close server failed", "name", req.Name, "id", req.ID, "err", err)
			return err
		}
	}

	if !req.Enabled {
		l.handler.control.ForgetInbound(key)
		return nil
	}

	if l.countersByID == nil {
		l.countersByID = make(map[string]*ingressCounters)
	}
	counters := l.countersByID[key]
	if counters == nil {
		counters = new(ingressCounters)
		l.countersByID[key] = counters
	}
	server, err := listenWith(req, &handlerWrap{id: req.ID, name: req.Name, handler: l, counters: counters}, l.fakeIPRanges,
		listenDeps{provider: l.authentication, hostLoopbackDialer: l.hostLoopbackDialer})
	if err != nil {
		log.Error("start contract server failed", "name", req.Name, "id", req.ID, "err", err)
		return err
	}

	log.Info("start contract server", "name", req.Name, "id", req.ID)
	l.store.Store(key, entry{contractConfig: &req, server: server, counters: counters})
	l.attachTun(key, req, server)

	return nil
}

func (l *Inbound) refreshInterfaces() {
	l.interfacesLock.Lock()
	defer l.interfacesLock.Unlock()

	ifaces := set.NewSet[string]()
	for _, v := range l.store.Range {
		if v.server.Interface() != "" {
			ifaces.Push(v.server.Interface())
		}
	}

	l.interfaces = ifaces
}

func (l *Inbound) Interfaces() *set.Set[string] {
	l.interfacesLock.RLock()
	defer l.interfacesLock.RUnlock()

	return l.interfaces
}

func (l *Inbound) Remove(name string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.removeLocked(name)
}

func (l *Inbound) removeLocked(name string) error {
	result := l.retryRouteCleanup()
	l.recordState(name, "stopping", "")
	defer delete(l.states, name)
	x, ok := l.store.LoadAndDelete(name)
	if !ok {
		l.handler.control.ForgetInbound(name)
		return result
	}
	if err := l.closeServer(x.server); err != nil {
		log.Error("close server failed", "name", name, "err", err)
		result = errors.Join(result, err)
	}
	l.handler.control.ForgetInbound(name)
	l.refreshInterfaces()
	return result
}

func (l *Inbound) SetHijackDnsFakeip(fakeip bool) {
	l.fakeip.Store(fakeip)
}

func (l *Inbound) SetHijackDns(enabled bool) {
	l.hijackDNS.Store(enabled)
}

func (l *Inbound) SetSniff(sniff bool) {
	l.handler.sniffer.SetEnabled(sniff)
}

func (l *Inbound) Close() error {
	l.trafficPolicyReady.Store(false)
	// Cancel before acquiring mu: the source may be finishing a callback that needs mu.
	if l.unsubscribeFakeIP != nil {
		l.unsubscribeFakeIP()
	}
	// Stop the background writer before the final flush and before SQLite closes.
	l.close()
	if l.statisticsDone != nil {
		<-l.statisticsDone
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return l.retryRouteCleanup()
	}
	l.closed = true
	result := l.retryRouteCleanup()
	for k, v := range l.store.Range {
		l.recordState(k, "stopping", "")
		log.Info("start close server", "name", k)
		if err := l.closeServer(v.server); err != nil {
			log.Error("close server failed", "name", k, "err", err)
			result = errors.Join(result, err)
		}
		l.handler.control.ForgetInbound(k)
		l.store.Delete(k)
		l.recordState(k, "disabled", "")
		log.Info("closed server", "name", k)
	}
	l.refreshInterfaces()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(result, l.handler.Close(), l.flushStatisticsLocked(ctx))
}

type handlerWrap struct {
	counters *ingressCounters
	handler  *Inbound
	name     string
	id       string
}

func (h *handlerWrap) HandleStream(meta *netapi.StreamMeta) {
	if h.counters != nil {
		h.counters.streams.Add(1)
	}
	meta.InboundName = h.name
	meta.InboundID = h.id
	h.handler.HandleStream(meta)
}

func (h *handlerWrap) HandlePacket(packet *netapi.Packet) {
	if h.counters != nil {
		h.counters.packets.Add(1)
	}
	packet.SetInbound(h.name, h.id)
	h.handler.HandlePacket(packet)
}

func (h *handlerWrap) HandlePing(packet *netapi.PingMeta) {
	if h.counters != nil {
		h.counters.pings.Add(1)
	}
	packet.InboundName = h.name
	packet.InboundID = h.id
	h.handler.HandlePing(packet)
}
