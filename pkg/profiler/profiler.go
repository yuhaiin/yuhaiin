package profiler

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/pprof"
	runtimepprof "runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/google/pprof/profile"
)

const (
	maxSessions = 10
	maxBytes    = 128 << 20
	maxCapture  = 32 << 20
	sessionTTL  = 30 * time.Minute
)

type sessionInfo struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"`
	Seconds     int       `json:"seconds"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"createdAt"`
	CompletedAt time.Time `json:"completedAt"`
	Size        int       `json:"size"`
	Error       string    `json:"error,omitempty"`
}

type session struct {
	info   sessionInfo
	raw    []byte
	cancel context.CancelFunc
	view   sessionView
}

type Service struct {
	mu         sync.Mutex
	sessions   map[string]*session
	cpuRunning atomic.Bool
	done       chan struct{}
	closed     bool
	stopOnce   sync.Once

	viewerInitErr error
}

var active atomic.Pointer[Service]

// New starts the service behind the management API and the web viewer. dataDir
// holds the viewer's settings when the platform has no user config directory.
func New(dataDir string) *Service {
	p := &Service{sessions: make(map[string]*session), done: make(chan struct{})}
	p.viewerInitErr = prepareViewerConfigDir(dataDir)
	if p.viewerInitErr != nil {
		log.Warn("pprof web viewer config unavailable", "err", p.viewerInitErr)
	}
	active.Store(p)
	go p.reapLoop()
	return p
}

func (p *Service) reapLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			p.mu.Lock()
			p.evictLocked(time.Now())
			p.mu.Unlock()
		case <-p.done:
			return
		}
	}
}

// Close cancels running captures and drops every session.
func (p *Service) Close() {
	p.stopOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		for _, s := range p.sessions {
			if s.cancel != nil {
				s.cancel()
			}
		}
		clear(p.sessions)
		p.mu.Unlock()
		close(p.done)
		active.CompareAndSwap(p, nil)
	})
}

func (p *Service) clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sessions {
		if s.cancel != nil {
			s.cancel()
		}
	}
	clear(p.sessions)
}

func (p *Service) evictLocked(now time.Time) {
	for id, s := range p.sessions {
		if s.info.Status != "running" && now.Sub(s.info.CompletedAt) > sessionTTL {
			delete(p.sessions, id)
		}
	}
	var finished []*session
	total := 0
	for _, s := range p.sessions {
		if s.info.Status != "running" {
			finished = append(finished, s)
			total += len(s.raw)
		}
	}
	sort.Slice(finished, func(i, j int) bool {
		return finished[i].info.CreatedAt.Before(finished[j].info.CreatedAt)
	})
	for i, s := range finished {
		if len(finished)-i <= maxSessions && total <= maxBytes {
			break
		}
		delete(p.sessions, s.info.ID)
		total -= len(s.raw)
	}
}

func (p *Service) list() []sessionInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.evictLocked(time.Now())
	out := make([]sessionInfo, 0, len(p.sessions))
	for _, s := range p.sessions {
		out = append(out, s.info)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (p *Service) get(id string) (*session, sessionInfo, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.evictLocked(time.Now())
	s, ok := p.sessions[id]
	if !ok {
		return nil, sessionInfo{}, false
	}
	return s, s.info, true
}

func (p *Service) remove(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[id]
	if !ok {
		return false
	}
	delete(p.sessions, id)
	if s.cancel != nil {
		s.cancel()
	}
	return true
}

func (p *Service) start(kind string, seconds int) (sessionInfo, int, error) {
	switch kind {
	case "cpu", "heap", "allocs", "goroutine", "mutex", "block":
	default:
		return sessionInfo{}, http.StatusBadRequest, errors.New("unsupported profile type")
	}
	if seconds < 0 || seconds > 120 ||
		(kind == "cpu" && seconds == 0) {
		return sessionInfo{}, http.StatusBadRequest, errors.New("invalid sampling duration")
	}
	if !enabled.Load() {
		return sessionInfo{}, http.StatusForbidden, errors.New("profiling is disabled")
	}
	if kind == "cpu" && !p.cpuRunning.CompareAndSwap(false, true) {
		return sessionInfo{}, http.StatusConflict, errors.New("a CPU profile is already running")
	}
	releaseCPU := func() {
		if kind == "cpu" {
			p.cpuRunning.Store(false)
		}
	}
	var secret [24]byte
	if _, err := rand.Read(secret[:]); err != nil {
		releaseCPU()
		return sessionInfo{}, http.StatusInternalServerError, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	info := sessionInfo{
		ID: hex.EncodeToString(secret[:]), Type: kind, Seconds: seconds,
		Status: "running", CreatedAt: time.Now(),
	}
	p.mu.Lock()
	if p.closed || !enabled.Load() {
		p.mu.Unlock()
		cancel()
		releaseCPU()
		return sessionInfo{}, http.StatusForbidden, errors.New("profiling is disabled")
	}
	active := 0
	for _, s := range p.sessions {
		if s.info.Status == "running" {
			active++
		}
	}
	if active >= 3 {
		p.mu.Unlock()
		cancel()
		releaseCPU()
		return sessionInfo{}, http.StatusTooManyRequests, errors.New("too many active profiles")
	}
	p.sessions[info.ID] = &session{info: info, cancel: cancel}
	p.mu.Unlock()
	go func() {
		defer cancel()
		defer releaseCPU()
		raw, err := collectProfile(ctx, kind, seconds)
		p.mu.Lock()
		defer p.mu.Unlock()
		s, ok := p.sessions[info.ID]
		if !ok {
			return
		}
		s.info.CompletedAt = time.Now()
		s.cancel = nil
		switch {
		case ctx.Err() != nil || !enabled.Load():
			s.info.Status = "cancelled"
		case err != nil:
			s.info.Status = "failed"
			s.info.Error = err.Error()
		default:
			s.info.Status = "completed"
			s.info.Size = len(raw)
			s.raw = raw
		}
		p.evictLocked(time.Now())
	}()
	return info, http.StatusAccepted, nil
}

func collectProfile(ctx context.Context, kind string, seconds int) ([]byte, error) {
	var buf bytes.Buffer
	if kind == "cpu" {
		// Coordinate with the existing runtime pprof toggle. Only the active
		// collector owns the CPU sampling window.
		enableMu.Lock()
		if !enabled.Load() {
			enableMu.Unlock()
			return nil, errors.New("profiling is disabled")
		}
		err := runtimepprof.StartCPUProfile(&buf)
		enableMu.Unlock()
		if err != nil {
			return nil, err
		}
		timer := time.NewTimer(time.Duration(seconds) * time.Second)
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
		enableMu.Lock()
		runtimepprof.StopCPUProfile()
		enableMu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	} else {
		collector := &profileResponse{header: make(http.Header)}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/debug/pprof/"+kind, nil)
		if seconds > 0 {
			req.URL.RawQuery = "seconds=" + strconv.Itoa(seconds)
		}
		pprof.Handler(kind).ServeHTTP(collector, req)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if collector.err != nil {
			return nil, collector.err
		}
		if collector.status != 0 && collector.status != http.StatusOK {
			return nil, fmt.Errorf("pprof returned HTTP %d: %s", collector.status, collector.buffer.String())
		}
		buf = collector.buffer
	}
	if buf.Len() == 0 || buf.Len() > maxCapture {
		return nil, fmt.Errorf("invalid profile size: %d bytes", buf.Len())
	}
	if _, err := profile.ParseData(buf.Bytes()); err != nil {
		return nil, fmt.Errorf("invalid pprof data: %w", err)
	}
	return buf.Bytes(), nil
}

type profileResponse struct {
	header http.Header
	buffer bytes.Buffer
	status int
	err    error
}

func (w *profileResponse) Header() http.Header    { return w.header }
func (w *profileResponse) WriteHeader(status int) { w.status = status }
func (w *profileResponse) Write(b []byte) (int, error) {
	if w.buffer.Len()+len(b) > maxCapture {
		w.err = errors.New("profile exceeds 32 MiB")
		return 0, w.err
	}
	return w.buffer.Write(b)
}

// Register adds the session API through handle and the viewer directly to mux.
func (p *Service) Register(mux *http.ServeMux, handle func(*http.ServeMux, string, func(http.ResponseWriter, *http.Request) error)) {
	handle(mux, "GET /api/v2/profiler/sessions", func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		return json.NewEncoder(w).Encode(struct {
			Enabled  bool          `json:"enabled"`
			Sessions []sessionInfo `json:"sessions"`
		}{enabled.Load(), p.list()})
	})
	handle(mux, "POST /api/v2/profiler/sessions", func(w http.ResponseWriter, r *http.Request) error {
		var input struct {
			Type    string `json:"type"`
			Seconds int    `json:"seconds"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input); err != nil {
			http.Error(w, "invalid profile request", http.StatusBadRequest)
			return nil
		}
		info, status, err := p.start(input.Type, input.Seconds)
		if err != nil {
			http.Error(w, err.Error(), status)
			return nil
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		return json.NewEncoder(w).Encode(info)
	})
	handle(mux, "DELETE /api/v2/profiler/sessions/{id}", func(w http.ResponseWriter, r *http.Request) error {
		if !p.remove(r.PathValue("id")) {
			http.NotFound(w, r)
			return nil
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
	// The unpredictable, expiring session ID is a scoped viewer capability.
	// Unlike the API, it never embeds the administrator's Basic credentials.
	mux.HandleFunc("GET /debug/profiler/", p.serveView)
}

func (p *Service) serveView(w http.ResponseWriter, r *http.Request) {
	if !enabled.Load() {
		http.NotFound(w, r)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/debug/profiler/")
	id, suffix, _ := strings.Cut(path, "/")
	if len(id) != 48 {
		http.NotFound(w, r)
		return
	}
	s, info, ok := p.get(id)
	if !ok || info.Status != "completed" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if suffix == "" {
		http.Redirect(w, r, "/debug/profiler/"+id+"/flamegraph", http.StatusFound)
		return
	}
	if suffix == "download" {
		w.Header().Set("Content-Type", "application/vnd.google.protobuf+gzip")
		w.Header().Set("Content-Disposition", "attachment; filename=profile.pb.gz")
		_, _ = w.Write(s.raw)
		return
	}
	if suffix == "graph" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'")
		_, _ = io.WriteString(w, graphBridgePage)
		return
	}
	if suffix == "dot" {
		// The session ID is an expiring unguessable capability. The React app
		// may run on another origin; requests omit browser credentials.
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if !validGraphQuery(r.URL.RawQuery) {
			http.Error(w, "invalid graph query", http.StatusBadRequest)
			return
		}
		dot, err := renderDOT(s.raw, r.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/vnd.graphviz; charset=utf-8")
		_, _ = io.WriteString(w, dot)
		return
	}

	if p.viewerInitErr != nil {
		http.Error(w, "pprof viewer unavailable: "+p.viewerInitErr.Error(), http.StatusInternalServerError)
		return
	}
	handlers, err := s.view.handlersFor(s.raw)
	if err != nil {
		http.Error(w, "pprof viewer unavailable: "+err.Error(), http.StatusInternalServerError)
		return
	}
	h := handlers["/"+suffix]
	if h == nil || suffix == "saveconfig" || suffix == "deleteconfig" {
		http.NotFound(w, r)
		return
	}
	// Official templates use relative paths, allowing them to live beneath
	// /debug/profiler/<session-id>/ without an additional listener.
	clone := r.Clone(r.Context())
	clone.URL.Path = "/" + suffix
	// google/pprof uses a process-global currentConfig; DOT generation
	// temporarily changes it. Keep official handlers outside that window.
	viewerInitMu.Lock()
	defer viewerInitMu.Unlock()
	h.ServeHTTP(responsiveWriter{ResponseWriter: w}, clone)
}
