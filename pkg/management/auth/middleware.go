package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/httpapi"
	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/oauth"
	"github.com/Asutorufa/yuhaiin/pkg/management/oauthserver"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/management/traffic"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

// Middleware installs local users, setup, password sessions and token RBAC.
// Only server executables opt in; native Android does not import this package.
// Runtime shares one private identity store between management and traffic.
type Runtime struct {
	Audit     *audit.Forwarder
	Resources *traffic.ResourcePolicies
	Access    *traffic.AccessPolicies
	store     *identity.Store
	passwords *identity.PasswordService
	Proxy     *traffic.ProxyCredentials
	Upstream  *traffic.UpstreamCredentials
	// Authorization is the OAuth 2.1 Authorization Server, set by Middleware.
	Authorization   *oauthserver.Server
	resourceServers []func(*httpapi.Operations) (ResourceServer, error)
	db              io.Closer
}

type RuntimeOptions struct {
	// InitializationCode overrides random generation for unfinished setup only.
	// Nil generates a random code; a non-nil empty or malformed value is invalid.
	// This secret is never printed or persisted in plaintext.
	InitializationCode *string
	// ResourceServers are served next to the management API, from the same
	// operations and behind the same gate.
	ResourceServers []func(*httpapi.Operations) (ResourceServer, error)
}

// ResourceServer is an OAuth protected resource with its own endpoint.
type ResourceServer struct {
	Resource   oauth.Resource
	Handler    http.Handler
	Methods    []string
	Permission permission.Permission
}

func Middleware(ctx context.Context, mux *http.ServeMux, options httpapi.MiddlewareOptions) (http.Handler, io.Closer, error) {
	runtime, err := OpenRuntime(ctx, options.DataDirectory)
	if err != nil {
		return nil, nil, err
	}
	handler, _, err := runtime.Middleware(ctx, mux, options)
	if err != nil {
		_ = runtime.Close()
		return nil, nil, err
	}
	return handler, runtime, nil
}

func OpenRuntime(ctx context.Context, directory string) (_ *Runtime, err error) {
	return OpenRuntimeWithOptions(ctx, directory, RuntimeOptions{})
}

func OpenRuntimeWithOptions(ctx context.Context, directory string, options RuntimeOptions) (_ *Runtime, err error) {
	if directory == "" {
		return nil, errors.New("management authentication requires a data directory")
	}

	db, err := storagesqlite.OpenManagement(ctx, filepath.Join(directory, "management.db"))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()
	store := identity.NewStore(db.DB())
	passwords, err := identity.NewPasswordService(ctx, store)
	if err != nil {
		return nil, err
	}
	if err := secret.SetReferenceKey(passwords.ReferenceKey()); err != nil {
		return nil, err
	}
	code, err := store.StartInitialization(ctx, options.InitializationCode)
	if err != nil {
		return nil, err
	}
	if code.Secret != "" {
		// Deliberately use local startup output, not the persistent/HTTP log stream.
		if err := writeInitializationNotice(os.Stderr, code, options.InitializationCode != nil); err != nil {
			return nil, fmt.Errorf("write management initialization code: %w", err)
		}
	}
	proxy, err := traffic.NewProxyCredentials(ctx, store)
	if err != nil {
		return nil, err
	}
	access, err := traffic.NewAccessPolicies(ctx, store)
	if err != nil {
		_ = proxy.Close()
		return nil, err
	}
	resources, err := traffic.NewResourcePolicies(ctx, store, proxy, access.Controller)
	if err != nil {
		_ = access.Controller.Close()
		_ = proxy.Close()
		return nil, err
	}
	audit, err := audit.NewForwarder(ctx, store.Audit, nil)
	if err != nil {
		_ = resources.Close()
		_ = access.Controller.Close()
		_ = proxy.Close()
		return nil, err
	}
	upstream, err := traffic.NewUpstreamCredentials(ctx, store)
	if err != nil {
		_ = audit.Close()
		_ = resources.Close()
		_ = access.Controller.Close()
		_ = proxy.Close()
		return nil, err
	}
	return &Runtime{Audit: audit, Resources: resources, Access: access, store: store, passwords: passwords, Proxy: proxy, Upstream: upstream, resourceServers: options.ResourceServers, db: db}, nil
}

// ManagementAPIResource is the existing HTTP management API as an OAuth
// protected resource. Its scopes are every delegable permission except
// mcp:connect and secrets:read: an OAuth client of the API never receives the
// secret-reveal capability. Each route keeps the permission it already
// declares in ManagementPermissions.
func ManagementAPIResource() oauth.Resource {
	scopes := slices.DeleteFunc(permission.DelegableValues(), func(p permission.Permission) bool { return p == permission.MCPConnect || p == permission.SecretsRead })
	return oauth.Resource{ID: "api", Name: "Yuhaiin management API", Path: "/api", Prefixes: []string{"/api/", "/debug/", "/metrics"}, Scopes: scopes, LegacyCredentials: true}
}

// protectedResources registers the OAuth protected resources served by this
// process. Only server executables reach this code: native Android does not
// install the identity middleware and therefore has no Authorization Server,
// MCP endpoint or OAuth tables.
func (r *Runtime) protectedResources(mux *http.ServeMux, permissions map[string]permission.Permission, options httpapi.MiddlewareOptions) (*oauth.Registry, error) {
	registry := &oauth.Registry{}
	if err := registry.Register(ManagementAPIResource()); err != nil {
		return nil, err
	}
	if options.Operations == nil {
		return registry, nil
	}
	for _, open := range r.resourceServers {
		server, err := open(options.Operations)
		if err != nil {
			return nil, err
		}
		if err := registry.Register(server.Resource); err != nil {
			return nil, err
		}
		for _, method := range server.Methods {
			pattern := method + " " + server.Resource.Path
			permissions[pattern] = server.Permission
			mux.Handle(pattern, server.Handler)
		}
	}
	return registry, nil
}

func writeInitializationNotice(output io.Writer, code identity.InitializationCode, configured bool) error {
	message := "Initialization code: " + code.Secret + "\n"
	restart := "Restarting before setup completes replaces this code."
	if configured {
		message = "Using the configured initialization code (value hidden).\n"
		restart = "Restarting before setup completes renews the configured code for 15 minutes."
	}
	_, err := fmt.Fprintf(output, "Management setup required. Open the Web UI and create an administrator.\n%sExpires at: %s (15 minutes). %s\n", message, time.Unix(code.ExpiresAt, 0).Format(time.RFC3339), restart)
	return err
}

func (r *Runtime) Close() error {
	r.Upstream.Close()
	var resourceErr, auditErr error
	if r.Audit != nil {
		auditErr = r.Audit.Close()
	}
	if r.Resources != nil {
		resourceErr = r.Resources.Close()
	}
	return errors.Join(auditErr, resourceErr, r.Access.Controller.Close(), r.Proxy.Close(), r.db.Close())
}

func (r *Runtime) Middleware(ctx context.Context, mux *http.ServeMux, options httpapi.MiddlewareOptions) (http.Handler, io.Closer, error) {
	permissions := make(map[string]permission.Permission)
	maps.Copy(permissions, httpapi.ManagementPermissions())
	maps.Copy(permissions, map[string]permission.Permission{
		"GET /metrics":                          permission.MetricsRead,
		"GET /debug/pprof/":                     permission.Diagnostics,
		"GET /debug/pprof/cmdline":              permission.Diagnostics,
		"GET /debug/pprof/profile":              permission.Diagnostics,
		"GET /debug/pprof/symbol":               permission.Diagnostics,
		"GET /debug/pprof/trace":                permission.Diagnostics,
		"GET /debug/profiler/":                  permission.Diagnostics,
		"GET /api/v2/profiler/sessions":         permission.Diagnostics,
		"POST /api/v2/profiler/sessions":        permission.Diagnostics,
		"DELETE /api/v2/profiler/sessions/{id}": permission.Diagnostics,
	})
	resources, err := r.protectedResources(mux, permissions, options)
	if err != nil {
		return nil, nil, err
	}
	r.Authorization = oauthserver.New(r.store, resources)
	server := &Server{Resources: r.Resources, Access: r.Access, Store: r.store, Passwords: r.passwords, Proxy: r.Proxy, Upstream: r.Upstream, Usage: options.UserUsage, Permissions: permissions, AcceptOrigin: options.AcceptOrigin,
		Authorization: r.Authorization}
	server.Register(mux)
	// The recovery UI is Core-owned static HTML/JS. Permit reading it without
	// credentials so a broken OTA cannot lock administrators out. Its reset
	// RPC remains authenticated and requires UpdateManage.
	server.public["GET /__ui_recovery"] = true
	server.public["GET /__ui_recovery.js"] = true
	return server.Wrap(mux), nil, nil
}
