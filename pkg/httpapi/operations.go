package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

// Operations exposes the v2 RPC actions independently of HTTP. The HTTP
// adapter and other resource servers (such as MCP) run the same handlers, with
// the same request and response DTOs, permissions and secret redaction; no
// transport re-implements business logic or calls the API over loopback.
type Operations struct {
	api rpcAPI
}

// NewOperations builds the operation set for services.
func NewOperations(services Services) *Operations {
	return &Operations{api: rpcAPI{services: services}}
}

// ErrUnknownOperation is returned for names that are not RPC operations.
var ErrUnknownOperation = errors.New("unknown operation")

// Permission returns the permission required by the named operation. Stream
// endpoints are not operations.
func (o *Operations) Permission(name string) (permission.Permission, bool) {
	endpoint, ok := endpointsByName[name]
	return endpoint.permission, ok && endpoint.operation != nil
}

// Invoke runs the named operation with a JSON request body; an empty body is an
// empty request. It enforces the operation's permission against the principal
// recorded in ctx, so a caller cannot skip authorization by choosing a different
// transport.
func (o *Operations) Invoke(ctx context.Context, name string, request []byte) (any, error) {
	endpoint, ok := endpointsByName[name]
	if !ok || endpoint.operation == nil {
		return nil, ErrUnknownOperation
	}
	if !permission.Allowed(ctx, endpoint.permission) {
		return nil, &rpcError{status: http.StatusForbidden, code: "permission_denied", message: "missing permission " + string(endpoint.permission)}
	}
	if len(request) == 0 {
		request = []byte("{}")
	}
	return endpoint.invoke(ctx, o.api, request)
}

// RegisterOperations registers the HTTP routes of ops.
func RegisterOperations(register RegisterFunc, ops *Operations) {
	// Cross-origin JSON RPC clients send an OPTIONS preflight because they use
	// Content-Type: application/json and may include Authorization. ServeMux
	// otherwise answers 405 since the actual endpoints are POST-only.
	register("OPTIONS /api/v2/rpc/", func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
	for _, endpoint := range endpoints {
		register(endpoint.pattern, func(w http.ResponseWriter, r *http.Request) error {
			return endpoint.serveHTTP(ops.api, w, r)
		})
	}
}
