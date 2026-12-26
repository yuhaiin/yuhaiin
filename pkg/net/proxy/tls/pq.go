package tls

import (
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
)

const (
	// PQModePrefer prefers hybrid post-quantum key exchange and falls back to
	// classical algorithms when the peer does not support it. This is also the
	// behavior when PQMode is empty (zero-value backward compatibility).
	PQModePrefer = "prefer"
	// PQModeRequire enforces TLS 1.3 and restricts key exchange curves to hybrid
	// post-quantum groups, preventing classical downgrade.
	PQModeRequire = "require"
)

// NormalizePQMode validates and canonicalizes a PQ mode string.
func NormalizePQMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "":
		return "", nil
	case PQModePrefer:
		return PQModePrefer, nil
	case PQModeRequire:
		return PQModeRequire, nil
	default:
		return "", fmt.Errorf("unsupported pq_mode %q: expected prefer or require", mode)
	}
}

// IsStrictPQ reports whether mode requires post-quantum key exchange with no
// classical downgrade.
func IsStrictPQ(mode string) bool {
	return strings.EqualFold(strings.TrimSpace(mode), PQModeRequire)
}

// PreferredPQCurves returns the hybrid post-quantum TLS 1.3 key exchange groups.
func PreferredPQCurves() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
	}
}

// ApplyPQPolicy applies the configured post-quantum policy to cfg.
// Empty or "prefer" preserves Go's default opportunistic hybrid PQ negotiation
// with classical fallback, and logs when a connection fell back; "require" locks
// TLS 1.3 and hybrid PQ groups only.
func ApplyPQPolicy(cfg *tls.Config, mode string) {
	if cfg == nil {
		return
	}
	if !IsStrictPQ(mode) {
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
		return
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = PreferredPQCurves()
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
	// TLS 1.3 always has a group, so zero means the TLS stack did not report it.
	if state.CurveID == 0 && state.Version >= tls.VersionTLS13 {
		return
	}
	if !slices.Contains(PreferredPQCurves(), state.CurveID) {
		f.Log(protocol, state.CurveID.String(), "server_name", state.ServerName, "version", tls.VersionName(state.Version))
	}
}
