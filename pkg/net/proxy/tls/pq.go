package tls

import (
	"crypto/tls"
	"fmt"
	"strings"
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
// with classical fallback; "require" locks TLS 1.3 and hybrid PQ groups only.
func ApplyPQPolicy(cfg *tls.Config, mode string) {
	if cfg == nil || !IsStrictPQ(mode) {
		return
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = PreferredPQCurves()
}
