package cert

import (
	"crypto/x509"
	"errors"
)

// ErrNoRootCA reports a CA bundle without any PEM certificate.
var ErrNoRootCA = errors.New("CA bundle contains no PEM certificate")

// LoadRootCAs returns the system roots plus the certificates of an optional PEM
// bundle. A system without roots yields only the bundle. On error the pool
// still holds the system roots.
func LoadRootCAs[T ~string | ~[]byte](bundle T) (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if len(bundle) != 0 && !roots.AppendCertsFromPEM([]byte(bundle)) {
		return roots, ErrNoRootCA
	}
	return roots, nil
}

// OnlyRootCAs returns the certificates of a PEM bundle without the system
// roots, or nil for an empty bundle, which makes crypto/tls use the system's.
func OnlyRootCAs(bundle string) (*x509.CertPool, error) {
	if bundle == "" {
		return nil, nil
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(bundle)) {
		return nil, ErrNoRootCA
	}
	return roots, nil
}
