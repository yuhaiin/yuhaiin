package profiler

import (
	"net/http"
	"net/http/pprof"
	"os"
	"runtime"
	"runtime/debug"
	runtimepprof "runtime/pprof"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var (
	enabled    atomic.Bool
	configured atomic.Bool
	enableMu   sync.Mutex
)

// SetEnabled turns runtime sampling and every profiling route on or off.
func SetEnabled(on bool) {
	configured.Store(true)
	if disabledByEnv, _ := strconv.ParseBool(os.Getenv("DISABLED_PPROF")); disabledByEnv {
		on = false
	}

	enableMu.Lock()
	defer enableMu.Unlock()
	if enabled.Load() == on {
		return
	}

	enabled.Store(on)
	if on {
		// The HTTP CPU profile handler starts and drains its own collector.
		// Starting runtime sampling here leaves an unread buffer and pollutes
		// the first requested profile with samples from before the request.
		// A 100 us block sampling interval still captures network waits without
		// recording almost every short packet-processing synchronization.
		runtime.SetBlockProfileRate(int(100 * time.Microsecond))
		runtime.SetMutexProfileFraction(20)
		return
	}

	if p := active.Load(); p != nil {
		p.clear()
	}
	runtimepprof.StopCPUProfile()
	runtime.SetBlockProfileRate(0)
	runtime.SetMutexProfileFraction(0)
	debug.FreeOSMemory()
}

func pprofHandler(handler func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !enabled.Load() {
			http.NotFound(w, r)
			return
		}
		// Go's leak detector cannot follow gVisor Sleeper's uintptr wake-up
		// references. It marks live workers as _Gleaked, then their next
		// Goready fatals with "bad g->status in ready". Reject this profile
		// before pprof.Index can trigger the detection GC (including debug=2).
		if r.URL.Path == "/debug/pprof/goroutineleak" {
			http.Error(w, "goroutineleak profiling is unavailable: incompatible with gVisor worker wake-ups; use /debug/pprof/goroutine instead", http.StatusNotImplemented)
			return
		}
		handler(w, r)
	}
}

// RegisterPprof adds the standard pprof routes, which answer 404 while profiling
// is disabled. Profiling starts enabled unless SetEnabled was called before.
func RegisterPprof(mux *http.ServeMux) {
	if !configured.Load() {
		SetEnabled(true)
	}
	mux.HandleFunc("GET /debug/pprof/", pprofHandler(pprof.Index))
	mux.HandleFunc("GET /debug/pprof/cmdline", pprofHandler(pprof.Cmdline))
	mux.HandleFunc("GET /debug/pprof/profile", pprofHandler(pprof.Profile))
	mux.HandleFunc("GET /debug/pprof/symbol", pprofHandler(pprof.Symbol))
	mux.HandleFunc("GET /debug/pprof/trace", pprofHandler(pprof.Trace))
}
