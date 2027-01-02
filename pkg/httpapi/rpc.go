package httpapi

import (
	"context"
	"errors"
	"net/http"
	"slices"

	contractbackup "github.com/Asutorufa/yuhaiin/pkg/contract/backup"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

type rpcError struct {
	status  int
	code    string
	message string
	cause   error
}

func (e *rpcError) Error() string { return e.message }
func (e *rpcError) Unwrap() error { return e.cause }

// domainErrors are the errors that keep their own meaning wherever they occur.
var domainErrors = []struct {
	status  int
	code    string
	matches []error
}{
	{http.StatusServiceUnavailable, "audit_unavailable", []error{secret.ErrAudit}},
	{http.StatusForbidden, "permission_denied", []error{secret.ErrManage, secret.ErrSecurity, secret.ErrExecute, secret.ErrAuthorization, secret.ErrRetrieval}},
	{http.StatusConflict, "secret_reference_conflict", []error{secret.ErrPreserved}},
	{http.StatusConflict, "backup_busy", []error{contractbackup.ErrBusy}},
	{http.StatusConflict, "conflict", []error{store.ErrConflict}},
}

// badRequest reports err as the caller's mistake, unless it is a domain error or
// already has a status.
func badRequest(err error) error {
	if status, code, message := ErrorStatus(err); code != "internal_error" {
		return &rpcError{status: status, code: code, message: message, cause: err}
	}
	return &rpcError{status: http.StatusBadRequest, code: "bad_request", message: err.Error(), cause: err}
}

func unavailable(message string) error {
	return &rpcError{status: http.StatusServiceUnavailable, code: "unavailable", message: message}
}

func notFound(err error) error {
	return &rpcError{status: http.StatusNotFound, code: "not_found", message: err.Error()}
}

func writeRPCError(w http.ResponseWriter, err error) error {
	if inUse, ok := errors.AsType[*store.ResourceInUseError](err); ok {
		return writeJSON(w, http.StatusConflict, errorBody{Error: errorPayload{Code: "resource_in_use", Message: inUse.Error(), References: inUse.References}})
	}
	status, code, message := ErrorStatus(err)
	return writeError(w, status, code, message)
}

// ErrorStatus classifies an operation error exactly as the HTTP API reports
// it, so other transports (such as MCP) present the same result.
func ErrorStatus(err error) (status int, code, message string) {
	for _, known := range domainErrors {
		if slices.ContainsFunc(known.matches, func(match error) bool { return errors.Is(err, match) }) {
			return known.status, known.code, err.Error()
		}
	}
	if inUse, ok := errors.AsType[*store.ResourceInUseError](err); ok {
		return http.StatusConflict, "resource_in_use", inUse.Error()
	}
	if rpcErr, ok := errors.AsType[*rpcError](err); ok {
		return rpcErr.status, rpcErr.code, rpcErr.message
	}
	return http.StatusInternalServerError, "internal_error", err.Error()
}

// redactResponse removes secrets from a response unless the request holds
// the explicit reveal capability, as the HTTP adapter does.
func redactResponse[Response any](ctx context.Context, response *Response) (any, error) {
	if capabilities, managed := secret.FromContext(ctx); managed && !capabilities.Reveal {
		redacted, err := secret.Redact(response)
		if err != nil {
			return nil, &rpcError{status: http.StatusInternalServerError, code: "internal_error", message: "response redaction failed"}
		}
		return redacted, nil
	}
	return response, nil
}

type emptyRequest struct{}
type emptyResponse struct{}
