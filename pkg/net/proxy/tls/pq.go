package tls

import (
	"crypto/tls"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
)

// LogPQFallback reports connections of cfg that used a classical key exchange.
// Go's crypto/tls already prefers hybrid ML-KEM groups and falls back when the
// peer lacks them. The report is limited per cfg and its clones, so call it once
// for a config that serves many connections.
func LogPQFallback(cfg *tls.Config) {
	var fallback PQFallbackLog
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if verify != nil {
			if err := verify(state); err != nil {
				return err
			}
		}
		fallback.LogTLS("tls", state)
		return nil
	}
}

// pqFallbackInterval bounds how often one PQFallbackLog reports.
const pqFallbackInterval = 10 * time.Minute

// PQFallbackLog reports connections of one endpoint that used a classical key
// exchange. The zero value is ready to use.
type PQFallbackLog struct{ last atomic.Int64 }

// Log reports a fallback, at most once per pqFallbackInterval.
func (f *PQFallbackLog) Log(protocol, keyExchange string, args ...any) {
	now := time.Now().UnixNano()
	last := f.last.Load()
	if last != 0 && now-last < int64(pqFallbackInterval) || !f.last.CompareAndSwap(last, now) {
		return
	}
	log.Info("connection fell back to a classical key exchange", append([]any{"protocol", protocol, "key_exchange", keyExchange}, args...)...)
}

// LogTLS reports state if it used a classical key exchange.
func (f *PQFallbackLog) LogTLS(protocol string, state tls.ConnectionState) {
	switch state.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return
	case 0:
		// TLS 1.3 always has a group, so the TLS stack did not report it.
		if state.Version >= tls.VersionTLS13 {
			return
		}
	}
	f.Log(protocol, state.CurveID.String(), "server_name", state.ServerName, "version", tls.VersionName(state.Version))
}
