package metrics

import (
	"os"
	"runtime"
	"sync"
	"time"

	"codeberg.org/miekg/dns/dnsutil"
	"github.com/Asutorufa/yuhaiin/pkg/utils/atomicx"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

type FlowCounter interface {
	LoadRunningDownload() uint64
	LoadRunningUpload() uint64
}

type flowCounterEmpty struct{}

func (c flowCounterEmpty) LoadRunningDownload() uint64 { return 0 }
func (c flowCounterEmpty) LoadRunningUpload() uint64   { return 0 }

var (
	flowCounter = atomicx.NewValue(FlowCounter(flowCounterEmpty{}))
	once        sync.Once
)

func SetFlowCounter(c FlowCounter) {
	flowCounter.Store(c)

	once.Do(func() {
		hostname, _ := os.Hostname()
		labels := prometheus.Labels{
			"hostname": hostname,
			"os":       runtime.GOOS,
			"arch":     runtime.GOARCH,
		}

		Counter = NewPrometheus()

		promauto.NewCounterFunc(prometheus.CounterOpts{
			Name:        "yuhaiin_download_bytes_total",
			Help:        "The total number of download bytes",
			ConstLabels: labels,
		}, func() float64 { return float64(flowCounter.Load().LoadRunningDownload()) })

		promauto.NewCounterFunc(prometheus.CounterOpts{
			Name:        "yuhaiin_upload_bytes_total",
			Help:        "The total number of upload bytes",
			ConstLabels: labels,
		}, func() float64 { return float64(flowCounter.Load().LoadRunningUpload()) })
	})
}

var Counter Metrics = &EmptyMetrics{}

type Metrics interface {
	AddDNSAdmissionResult(string)
	ObserveDNSAdmissionWait(string, time.Duration)
	AddReceiveUDPPacket()
	AddSendUDPPacket()
	AddReceiveUDPDroppedPacket()
	AddSendUDPDroppedPacket()
	AddReceiveUDPPacketSize(size int)
	AddSendUDPPacketSize(size int)
	AddConnection(addr string)
	AddGeoCountry(country string)
	AddBlockConnection(addr string)
	RemoveConnection(n int)
	AddStreamConnectDuration(t time.Duration)
	AddDNSProcess(domain string)
	AddLookupIP(t uint16)
	AddLookupIPFailed(rcode string, t uint16)
	AddTCPDialFailed(addr string)

	AddStreamRequest()
	AddPacketRequest()
	AddPingRequest()
	AddListenerNetworkRequest()
	AddListenerTransportRequest()
	AddHappyEyeballsv2DialRequest()
	AddHappyEyeballsIPsAttempted(int)
	AddHysteria2HappyEyeballsDialRequest()
	AddHysteria2HappyEyeballsIPsAttempted(int)
	AddDnsQueryDuration(string, time.Duration)
	AddDnsQuery(string)
	AddDnsQueryError(string)

	AddFakeIPCacheHit()
	AddFakeIPCacheMiss()

	AddTrieMatchDuration(time.Duration)

	// AddDNSResponseWriteError counts responses that were produced but could
	// not be delivered to the DNS client.
	AddDNSResponseWriteError()
	// DNS history observes requests only while history recording is enabled.
	AddDNSQueryOutcome(outcome string)
	AddDNSHistoryRecords(n int)
	AddDNSHistoryRecordDropped()
	AddDNSHistoryPersistenceErrors(n int)
	SetDNSHistoryQueueSize(n int)
	ObserveDNSHistoryFlush(time.Duration)
}

type EmptyMetrics struct{}

func (*EmptyMetrics) AddDNSAdmissionResult(string)                  {}
func (*EmptyMetrics) ObserveDNSAdmissionWait(string, time.Duration) {}

func (m *EmptyMetrics) AddReceiveUDPPacket()                      {}
func (m *EmptyMetrics) AddSendUDPPacket()                         {}
func (m *EmptyMetrics) AddReceiveUDPDroppedPacket()               {}
func (m *EmptyMetrics) AddSendUDPDroppedPacket()                  {}
func (m *EmptyMetrics) AddReceiveUDPPacketSize(int)               {}
func (m *EmptyMetrics) AddSendUDPPacketSize(int)                  {}
func (m *EmptyMetrics) AddConnection(string)                      {}
func (m *EmptyMetrics) AddBlockConnection(string)                 {}
func (m *EmptyMetrics) RemoveConnection(int)                      {}
func (m *EmptyMetrics) AddStreamConnectDuration(time.Duration)    {}
func (m *EmptyMetrics) AddDNSProcess(string)                      {}
func (m *EmptyMetrics) AddLookupIPFailed(string, uint16)          {}
func (m *EmptyMetrics) AddLookupIP(uint16)                        {}
func (m *EmptyMetrics) AddTCPDialFailed(string)                   {}
func (m *EmptyMetrics) AddStreamRequest()                         {}
func (m *EmptyMetrics) AddPacketRequest()                         {}
func (m *EmptyMetrics) AddPingRequest()                           {}
func (m *EmptyMetrics) AddListenerNetworkRequest()                {}
func (m *EmptyMetrics) AddListenerTransportRequest()              {}
func (m *EmptyMetrics) AddHappyEyeballsv2DialRequest()            {}
func (m *EmptyMetrics) AddDnsQueryDuration(string, time.Duration) {}
func (m *EmptyMetrics) AddDnsQueryError(string)                   {}
func (m *EmptyMetrics) AddDnsQuery(string)                        {}
func (m *EmptyMetrics) AddHappyEyeballsIPsAttempted(int)          {}
func (m *EmptyMetrics) AddHysteria2HappyEyeballsDialRequest()     {}
func (m *EmptyMetrics) AddHysteria2HappyEyeballsIPsAttempted(int) {}
func (m *EmptyMetrics) AddFakeIPCacheHit()                        {}
func (m *EmptyMetrics) AddFakeIPCacheMiss()                       {}
func (m *EmptyMetrics) AddTrieMatchDuration(time.Duration)        {}
func (m *EmptyMetrics) AddGeoCountry(string)                      {}
func (m *EmptyMetrics) AddDNSResponseWriteError()                 {}
func (m *EmptyMetrics) AddDNSQueryOutcome(string)                 {}
func (m *EmptyMetrics) AddDNSHistoryRecords(int)                  {}
func (m *EmptyMetrics) AddDNSHistoryRecordDropped()               {}
func (m *EmptyMetrics) AddDNSHistoryPersistenceErrors(int)        {}
func (m *EmptyMetrics) SetDNSHistoryQueueSize(int)                {}
func (m *EmptyMetrics) ObserveDNSHistoryFlush(time.Duration)      {}

type Prometheus struct {
	DNSAdmissionResults     *prometheus.CounterVec
	DNSAdmissionWaitSeconds *prometheus.HistogramVec
	// Fixed label children, resolved on first use so the per-packet DNS path
	// skips the CounterVec/HistogramVec label hash and lock without exporting
	// zero series for stages that never happen. The maps are read-only.
	dnsAdmissionResults          map[string]*lazyChild[prometheus.Counter]
	dnsAdmissionWaits            map[string]*lazyChild[prometheus.Observer]
	TotalReceiveUDPPacket        prometheus.Counter
	TotalSendUDPPacket           prometheus.Counter
	TotalReceiveUDPDroppedPacket prometheus.Counter
	TotalSendUDPDroppedPacket    prometheus.Counter
	UDPReceivePacketSize         prometheus.Histogram
	UDPSendPacketSize            prometheus.Histogram

	TotalStreamRequest              prometheus.Counter
	TotalPacketRequest              prometheus.Counter
	TotalPingRequest                prometheus.Counter
	TotalListenerNetworkRequest     prometheus.Counter
	TotalListenerTransportRequest   prometheus.Counter
	TotalHappyEyeballsv2DialRequest prometheus.Counter
	HappyEyeballsv2IPsAttempted     prometheus.Histogram

	// QUIC attempts are counted apart from the TCP dialer's: each one is a full
	// authenticated handshake and a race happens once per session, not per flow.
	TotalHysteria2HappyEyeballsDialRequest prometheus.Counter
	Hysteria2HappyEyeballsIPsAttempted     prometheus.Histogram

	TotalConnection      prometheus.Counter
	TotalGeoCountry      *prometheus.CounterVec
	CurrentConnection    prometheus.Gauge
	TotalBlockConnection prometheus.Counter

	StreamConnectDurationSeconds prometheus.Histogram
	StreamConnectSummarySeconds  prometheus.Summary

	DNSServerProcessTotal   prometheus.Counter
	LookupIPFailedTotal     *prometheus.CounterVec
	LookupIPTotal           *prometheus.CounterVec
	DNSQueryDurationSeconds *prometheus.HistogramVec
	DNSQueryErrorTotal      *prometheus.CounterVec
	DNSQueryTotal           *prometheus.CounterVec

	TCPDialFailedTotal prometheus.Counter

	FakeIPCacheHitTotal  prometheus.Counter
	FakeIPCacheMissTotal prometheus.Counter

	TrieMatchDurationSeconds prometheus.Histogram

	DNSResponseWriteErrorsTotal      prometheus.Counter
	DNSQueriesByOutcomeTotal         *prometheus.CounterVec
	DNSHistoryRecordsTotal           prometheus.Counter
	DNSHistoryRecordDroppedTotal     prometheus.Counter
	DNSHistoryPersistenceErrorsTotal prometheus.Counter
	DNSHistoryQueueSize              prometheus.Gauge
	DNSHistoryFlushDurationSeconds   prometheus.Histogram
}

func NewPrometheus() *Prometheus {
	return newPrometheus(prometheus.DefaultRegisterer)
}

func newPrometheus(registerer prometheus.Registerer) *Prometheus {
	factory := promauto.With(registerer)
	hostname, _ := os.Hostname()
	labels := prometheus.Labels{
		"hostname": hostname,
		"os":       runtime.GOOS,
		"arch":     runtime.GOARCH,
	}

	p := &Prometheus{
		DNSAdmissionResults:     factory.NewCounterVec(prometheus.CounterOpts{Name: "yuhaiin_dns_admission_results_total", Help: "DNS cache hits, queued requests, overload rejections and canceled or expired completions", ConstLabels: labels}, []string{"result"}),
		DNSAdmissionWaitSeconds: factory.NewHistogramVec(prometheus.HistogramOpts{Name: "yuhaiin_dns_admission_wait_seconds", Help: "Time waiting in the DNS dispatch queue or for an upstream query permit", ConstLabels: labels, Buckets: []float64{.00001, .0001, .001, .01, .1, 1, 5, 10}}, []string{"stage"}),
		TotalReceiveUDPPacket: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_udp_receive_packets_total",
			Help:        "The total number of udp receive packets",
			ConstLabels: labels,
		}),
		TotalSendUDPPacket: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_udp_send_packets_total",
			Help:        "The total number of udp send packets",
			ConstLabels: labels,
		}),
		TotalReceiveUDPDroppedPacket: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_udp_receive_dropped_packets_total",
			Help:        "The total number of udp receive dropped packets",
			ConstLabels: labels,
		}),
		TotalSendUDPDroppedPacket: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_udp_send_dropped_packets_total",
			Help:        "The total number of udp send dropped packets",
			ConstLabels: labels,
		}),
		UDPReceivePacketSize: factory.NewHistogram(prometheus.HistogramOpts{
			Name:        "yuhaiin_udp_receive_packet_size_bytes",
			Help:        "The size of udp receive packet",
			Buckets:     []float64{2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 1500, 2048, 4096, 8192, 16384, 32768, 65536},
			ConstLabels: labels,
		}),
		UDPSendPacketSize: factory.NewHistogram(prometheus.HistogramOpts{
			Name:        "yuhaiin_udp_send_packet_size_bytes",
			Help:        "The size of udp send packet",
			Buckets:     []float64{2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 1500, 2048, 4096, 8192, 16384, 32768, 65536},
			ConstLabels: labels,
		}),
		TotalStreamRequest: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_stream_request_total",
			Help:        "The total number of stream request",
			ConstLabels: labels,
		}),
		TotalPacketRequest: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_packet_request_total",
			Help:        "The total number of packet request",
			ConstLabels: labels,
		}),
		TotalPingRequest: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_ping_request_total",
			Help:        "The total number of ping request",
			ConstLabels: labels,
		}),
		TotalListenerNetworkRequest: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_listener_network_request_total",
			Help:        "The total number of listener network request",
			ConstLabels: labels,
		}),
		TotalListenerTransportRequest: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_listener_transport_request_total",
			Help:        "The total number of listener transport request",
			ConstLabels: labels,
		}),
		TotalHappyEyeballsv2DialRequest: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_happy_eyeballsv2_dial_request_total",
			Help:        "The total number of happy eyeballv2 dial request",
			ConstLabels: labels,
		}),
		HappyEyeballsv2IPsAttempted: factory.NewHistogram(prometheus.HistogramOpts{
			Name:        "yuhaiin_happy_eyeballsv2_ip_attempts",
			Help:        "The number of happy eyeballv2 ip attempts for each dial request",
			ConstLabels: labels,
			Buckets:     []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 18, 20},
		}),
		TotalHysteria2HappyEyeballsDialRequest: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_hysteria2_happy_eyeballs_dial_request_total",
			Help:        "The total number of hysteria2 happy eyeballs connection attempts",
			ConstLabels: labels,
		}),
		Hysteria2HappyEyeballsIPsAttempted: factory.NewHistogram(prometheus.HistogramOpts{
			Name:        "yuhaiin_hysteria2_happy_eyeballs_ip_attempts",
			Help:        "The number of endpoints attempted for each hysteria2 session setup",
			ConstLabels: labels,
			Buckets:     []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 18, 20},
		}),

		TotalConnection: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_connection_total",
			Help:        "The total number of connections",
			ConstLabels: labels,
		}),
		TotalGeoCountry: factory.NewCounterVec(prometheus.CounterOpts{
			Name:        "yuhaiin_request_geo_country_total",
			Help:        "The total number of requests by country",
			ConstLabels: labels,
		}, []string{"country"}),
		CurrentConnection: factory.NewGauge(prometheus.GaugeOpts{
			Name:        "yuhaiin_connection_current",
			Help:        "The current number of connections",
			ConstLabels: labels,
		}),
		TotalBlockConnection: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_block_connection_total",
			Help:        "The total number of block connections",
			ConstLabels: labels,
		}),
		StreamConnectDurationSeconds: factory.NewHistogram(prometheus.HistogramOpts{
			Name:        "yuhaiin_stream_connect_duration_seconds",
			Help:        "The duration of tcp connect",
			Buckets:     []float64{0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1, 1.5, 2, 2.5, 3, 5, 10},
			ConstLabels: labels,
		}),
		StreamConnectSummarySeconds: factory.NewSummary(prometheus.SummaryOpts{
			Name:        "yuhaiin_stream_connect_summary_seconds",
			Help:        "The summary of tcp connect",
			ConstLabels: labels,
		}),
		DNSServerProcessTotal: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_dns_server_process_total",
			Help:        "The total number of dns process",
			ConstLabels: labels,
		}),
		LookupIPFailedTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name:        "yuhaiin_dns_lookup_ip_failed_total",
			Help:        "The total number of dns lookup ip failed",
			ConstLabels: labels,
		}, []string{"rcode", "type"}),
		LookupIPTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name:        "yuhaiin_dns_lookup_ip_total",
			Help:        "The total number of dns lookup ip",
			ConstLabels: labels,
		}, []string{"type"}),
		DNSQueryDurationSeconds: factory.NewHistogramVec(prometheus.HistogramOpts{
			Name:        "yuhaiin_dns_query_duration_seconds",
			Help:        "The duration of dns query",
			Buckets:     []float64{0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1, 1.5, 2, 2.5, 3, 5, 10},
			ConstLabels: labels,
		}, []string{"name"}),
		DNSQueryTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name:        "yuhaiin_dns_query_total",
			Help:        "The total number of dns query",
			ConstLabels: labels,
		}, []string{"name"}),
		DNSQueryErrorTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name:        "yuhaiin_dns_query_error_total",
			Help:        "The total number of dns query error",
			ConstLabels: labels,
		}, []string{"name"}),
		TCPDialFailedTotal: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_tcp_dial_failed_total",
			Help:        "The total number of tcp dial failed",
			ConstLabels: labels,
		}),

		DNSResponseWriteErrorsTotal: factory.NewCounter(prometheus.CounterOpts{Name: "yuhaiin_dns_response_write_errors_total", Help: "DNS responses that were produced but not delivered to the client", ConstLabels: labels}),
		// The outcome label is a fixed set; domains, clients and processes stay in DNS history.
		DNSQueriesByOutcomeTotal:         factory.NewCounterVec(prometheus.CounterOpts{Name: "yuhaiin_dns_queries_by_outcome_total", Help: "Completed client DNS requests by outcome, counted while DNS history is enabled", ConstLabels: labels}, []string{"outcome"}),
		DNSHistoryRecordsTotal:           factory.NewCounter(prometheus.CounterOpts{Name: "yuhaiin_dns_history_records_total", Help: "DNS history records persisted to SQLite", ConstLabels: labels}),
		DNSHistoryRecordDroppedTotal:     factory.NewCounter(prometheus.CounterOpts{Name: "yuhaiin_dns_history_record_dropped_total", Help: "DNS history records discarded because the history queue was full; the DNS requests themselves were served", ConstLabels: labels}),
		DNSHistoryPersistenceErrorsTotal: factory.NewCounter(prometheus.CounterOpts{Name: "yuhaiin_dns_history_persistence_errors_total", Help: "DNS history records lost to SQLite write failures", ConstLabels: labels}),
		DNSHistoryQueueSize:              factory.NewGauge(prometheus.GaugeOpts{Name: "yuhaiin_dns_history_queue_size", Help: "DNS history records waiting to be written", ConstLabels: labels}),
		DNSHistoryFlushDurationSeconds:   factory.NewHistogram(prometheus.HistogramOpts{Name: "yuhaiin_dns_history_flush_duration_seconds", Help: "Duration of one DNS history batch write", ConstLabels: labels, Buckets: []float64{.0005, .001, .005, .01, .05, .1, .5, 1, 5}}),

		FakeIPCacheHitTotal: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_fake_ip_cache_hit_total",
			Help:        "The total number of fake ip cache hit",
			ConstLabels: labels,
		}),
		FakeIPCacheMissTotal: factory.NewCounter(prometheus.CounterOpts{
			Name:        "yuhaiin_fake_ip_cache_miss_total",
			Help:        "The total number of fake ip cache miss",
			ConstLabels: labels,
		}),

		TrieMatchDurationSeconds: factory.NewHistogram(prometheus.HistogramOpts{
			Name:        "yuhaiin_trie_match_duration_seconds",
			Help:        "The duration of trie match",
			Buckets:     []float64{0.000005, 0.00001, 0.00002, 0.00005, 0.0001, 0.0002, 0.0005, 0.001, 0.002, 0.005, 0.01, 0.1, 1},
			ConstLabels: labels,
		}),
	}

	p.dnsAdmissionResults = make(map[string]*lazyChild[prometheus.Counter], len(dnsAdmissionResultLabels))
	for _, label := range dnsAdmissionResultLabels {
		p.dnsAdmissionResults[label] = &lazyChild[prometheus.Counter]{}
	}
	p.dnsAdmissionWaits = make(map[string]*lazyChild[prometheus.Observer], len(dnsAdmissionWaitLabels))
	for _, label := range dnsAdmissionWaitLabels {
		p.dnsAdmissionWaits[label] = &lazyChild[prometheus.Observer]{}
	}

	return p
}

// lazyChild caches one labeled child of a metric vector, created on first use.
type lazyChild[T any] struct {
	once  sync.Once
	child T
}

func (l *lazyChild[T]) get(create func() T) T {
	l.once.Do(func() { l.child = create() })
	return l.child
}

var (
	dnsAdmissionResultLabels = []string{"cache_hit", "queued", "budget_full", "queue_full", "expired", "canceled"}
	dnsAdmissionWaitLabels   = []string{"queue", "upstream"}
)

func (p *Prometheus) AddConnection(addr string) {
	p.TotalConnection.Inc()
	p.CurrentConnection.Inc()
}

func (p *Prometheus) AddBlockConnection(addr string) {
	p.TotalBlockConnection.Inc()
}

func (p *Prometheus) RemoveConnection(n int) {
	p.CurrentConnection.Sub(float64(n))
}

func (p *Prometheus) AddStreamConnectDuration(t time.Duration) {
	p.StreamConnectDurationSeconds.Observe(t.Seconds())
	p.StreamConnectSummarySeconds.Observe(t.Seconds())
}

func (p *Prometheus) AddDNSProcess(domain string) {
	p.DNSServerProcessTotal.Inc()
}

func (p *Prometheus) AddLookupIPFailed(rcode string, t uint16) {
	p.LookupIPFailedTotal.WithLabelValues(rcode, dnsutil.TypeToString(t)).Inc()
}

func (p *Prometheus) AddLookupIP(t uint16) {
	p.LookupIPTotal.WithLabelValues(dnsutil.TypeToString(t)).Inc()
}

func (p *Prometheus) AddTCPDialFailed(addr string) {
	p.TCPDialFailedTotal.Inc()
}

func (p *Prometheus) AddReceiveUDPPacket() {
	p.TotalReceiveUDPPacket.Inc()
}

func (p *Prometheus) AddSendUDPPacket() {
	p.TotalSendUDPPacket.Inc()
}

func (p *Prometheus) AddReceiveUDPDroppedPacket() {
	p.TotalReceiveUDPDroppedPacket.Inc()
}

func (p *Prometheus) AddSendUDPDroppedPacket() {
	p.TotalSendUDPDroppedPacket.Inc()
}

func (p *Prometheus) AddReceiveUDPPacketSize(size int) {
	p.UDPReceivePacketSize.Observe(float64(size))
}

func (p *Prometheus) AddSendUDPPacketSize(size int) {
	p.UDPSendPacketSize.Observe(float64(size))
}

func (p *Prometheus) AddStreamRequest() {
	p.TotalStreamRequest.Inc()
}

func (p *Prometheus) AddPacketRequest() {
	p.TotalPacketRequest.Inc()
}

func (p *Prometheus) AddPingRequest() {
	p.TotalPingRequest.Inc()
}

func (p *Prometheus) AddListenerNetworkRequest() {
	p.TotalListenerNetworkRequest.Inc()
}

func (p *Prometheus) AddListenerTransportRequest() {
	p.TotalListenerTransportRequest.Inc()
}

func (p *Prometheus) AddHappyEyeballsv2DialRequest() {
	p.TotalHappyEyeballsv2DialRequest.Inc()
}

func (p *Prometheus) AddDnsQueryDuration(name string, t time.Duration) {
	p.DNSQueryDurationSeconds.WithLabelValues(name).Observe(t.Seconds())
}

func (p *Prometheus) AddDnsQuery(name string) {
	p.DNSQueryTotal.WithLabelValues(name).Inc()
}

func (p *Prometheus) AddDnsQueryError(name string) {
	p.DNSQueryErrorTotal.WithLabelValues(name).Inc()
}

func (p *Prometheus) AddHappyEyeballsIPsAttempted(count int) {
	p.HappyEyeballsv2IPsAttempted.Observe(float64(count))
}

func (p *Prometheus) AddHysteria2HappyEyeballsDialRequest() {
	p.TotalHysteria2HappyEyeballsDialRequest.Inc()
}

func (p *Prometheus) AddHysteria2HappyEyeballsIPsAttempted(count int) {
	p.Hysteria2HappyEyeballsIPsAttempted.Observe(float64(count))
}

func (p *Prometheus) AddFakeIPCacheHit() {
	p.FakeIPCacheHitTotal.Inc()
}

func (p *Prometheus) AddFakeIPCacheMiss() {
	p.FakeIPCacheMissTotal.Inc()
}

func (p *Prometheus) AddTrieMatchDuration(t time.Duration) {
	p.TrieMatchDurationSeconds.Observe(t.Seconds())
}

func (p *Prometheus) AddGeoCountry(country string) {
	p.TotalGeoCountry.WithLabelValues(country).Inc()
}

func (p *Prometheus) AddDNSResponseWriteError() { p.DNSResponseWriteErrorsTotal.Inc() }
func (p *Prometheus) AddDNSQueryOutcome(outcome string) {
	p.DNSQueriesByOutcomeTotal.WithLabelValues(outcome).Inc()
}
func (p *Prometheus) AddDNSHistoryRecords(n int)  { p.DNSHistoryRecordsTotal.Add(float64(n)) }
func (p *Prometheus) AddDNSHistoryRecordDropped() { p.DNSHistoryRecordDroppedTotal.Inc() }
func (p *Prometheus) AddDNSHistoryPersistenceErrors(n int) {
	p.DNSHistoryPersistenceErrorsTotal.Add(float64(n))
}
func (p *Prometheus) SetDNSHistoryQueueSize(n int) { p.DNSHistoryQueueSize.Set(float64(n)) }
func (p *Prometheus) ObserveDNSHistoryFlush(d time.Duration) {
	p.DNSHistoryFlushDurationSeconds.Observe(d.Seconds())
}

func (p *Prometheus) AddDNSAdmissionResult(result string) {
	if c, ok := p.dnsAdmissionResults[result]; ok {
		c.get(func() prometheus.Counter { return p.DNSAdmissionResults.WithLabelValues(result) }).Inc()
		return
	}
	p.DNSAdmissionResults.WithLabelValues(result).Inc()
}

func (p *Prometheus) ObserveDNSAdmissionWait(stage string, duration time.Duration) {
	if o, ok := p.dnsAdmissionWaits[stage]; ok {
		o.get(func() prometheus.Observer { return p.DNSAdmissionWaitSeconds.WithLabelValues(stage) }).Observe(duration.Seconds())
		return
	}
	p.DNSAdmissionWaitSeconds.WithLabelValues(stage).Observe(duration.Seconds())
}
