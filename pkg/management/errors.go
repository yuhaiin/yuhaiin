// Package management holds what the management identity packages share.
package management

import "errors"

// Errors that the HTTP API maps to a status code.
var (
	ErrInvalid      = errors.New("invalid management request")
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrConflict     = errors.New("management identity conflict")
)
