package auth

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/httpapi"
	"github.com/Asutorufa/yuhaiin/pkg/management/oauth"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/security/configchange"
)

// Server wraps the application's actual ServeMux, including metrics, profiling,
// streaming and future registrations. No protected handler can bypass this gate
// by registering outside the v2 RPC adapter.
type Server struct {
	Changes      *ConfigurationChanges
	Resources    *ResourcePolicies
	Access       *AccessPolicies
	OAuth        *OAuthService
	Passkeys     *PasskeyService
	Proxy        *ProxyCredentials
	Usage        httpapi.UserUsage
	Upstream     *UpstreamCredentials
	Store        *Store
	Permissions  map[string]Permission
	AcceptOrigin func(string, *http.Request) bool
	Passwords    *PasswordService
	// Authorization is the optional OAuth 2.1 Authorization Server. Its
	// resource registry decides which resource a request path belongs to.
	Authorization *AuthorizationServer
	public        map[string]bool
}

func secureManagementChannel(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && peer.Addr().Unmap().IsLoopback()
}

func credentials(r *http.Request) (string, string) {
	// Never permit URL credentials, even alongside a valid header.
	if r.URL.Query().Has("token") {
		return "", ""
	}
	if r.Header.Get("Authorization") == "" {
		cookie, err := r.Cookie(sessionCookieName(r))
		if err == nil {
			return cookie.Value, "session"
		}
		return "", ""
	}
	scheme, secret, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok {
		return "", ""
	}
	switch {
	case strings.EqualFold(scheme, "Bearer") && (strings.HasPrefix(secret, oauth.AccessTokenPrefix) || strings.HasPrefix(secret, oauth.RefreshTokenPrefix)):
		// OAuth tokens share the Bearer scheme with API tokens but are a
		// distinct credential type, recognized by prefix and never looked up
		// as an API token (and vice versa).
		return secret, credentialOAuth
	case strings.EqualFold(scheme, "Bearer"):
		return secret, "token"
	case strings.EqualFold(scheme, "Session"):
		return secret, "session"
	default:
		return "", ""
	}
}

func (s *Server) resourceFor(path string) (oauth.Resource, bool) {
	if s.Authorization == nil {
		return oauth.Resource{}, false
	}
	return s.Authorization.resources.ForPath(path)
}

// authenticate resolves a request credential for the resource serving path.
// OAuth access tokens are accepted only by the resource they were issued for;
// sessions and API tokens only by resources that opted into them.
func (s *Server) authenticate(ctx context.Context, path, secret, kind string) (Principal, error) {
	resource, protected := s.resourceFor(path)
	if kind == credentialOAuth {
		if !protected {
			return Principal{}, ErrUnauthorized
		}
		return s.Authorization.Authenticate(ctx, secret, resource)
	}
	if protected && !resource.LegacyCredentials {
		return Principal{}, ErrUnauthorized
	}
	return s.Store.Authenticate(ctx, secret, kind)
}

// oauthChallenge returns the RFC 9728 challenge for path when the
// Authorization Server serves its resource, or "".
func (s *Server) oauthChallenge(ctx context.Context, path, code, scope string) string {
	resource, protected := s.resourceFor(path)
	if !protected {
		return ""
	}
	settings, err := s.Authorization.Settings(ctx)
	if err != nil || !settings.resourceEnabled(resource.ID) {
		return ""
	}
	return oauth.Challenge(resource.MetadataURL(settings.Issuer), code, scope)
}

func (s *Server) Wrap(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		// Only static assets are public; reserved management namespaces cannot
		// become static fallbacks when a route is missing or uses a wrong verb.
		if pattern == "GET /" && !strings.HasPrefix(r.URL.Path, "/api/") &&
			!strings.HasPrefix(r.URL.Path, "/debug/") && r.URL.Path != "/metrics" && !s.reservedOAuthPath(r.URL.Path) {
			mux.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !secureManagementChannel(r) {
			authError(w, http.StatusForbidden)
			return
		}
		origin := r.Header.Get("Origin")
		// OAuth discovery, token, revocation and registration endpoints serve
		// clients on any web origin. They never read cookies, so they answer
		// without credentials and cannot be used for cross-site requests that
		// ride on a management session.
		openCORS := s.Authorization != nil && openCORSPath(r.URL.Path)
		if origin != "" && !openCORS && (s.AcceptOrigin == nil || !s.AcceptOrigin(origin, r)) {
			authError(w, http.StatusForbidden)
			return
		}
		if origin != "" && openCORS {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, MCP-Protocol-Version")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		} else if origin != "" {
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Yuhaiin-Secret-Access, MCP-Protocol-Version, Mcp-Session-Id")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Session-Id")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), auditMonitorKey{}, s.Store))
		r = r.WithContext(withAuditRequest(r, pattern))
		if s.public[pattern] {
			mux.ServeHTTP(w, r)
			return
		}
		// A resource that accepts only OAuth tokens does not exist while the
		// Authorization Server or the resource is disabled.
		if resource, protected := s.resourceFor(r.URL.Path); protected && !resource.LegacyCredentials {
			if settings, err := s.Authorization.Settings(r.Context()); err != nil || !settings.resourceEnabled(resource.ID) {
				authError(w, http.StatusNotFound)
				return
			}
		}
		secret, kind := credentials(r)
		p, err := s.authenticate(r.Context(), r.URL.Path, secret, kind)
		if err != nil {
			code := ""
			if secret != "" {
				code = "invalid_token"
			}
			if challenge := s.oauthChallenge(r.Context(), r.URL.Path, code, ""); challenge != "" {
				w.Header().Set("WWW-Authenticate", challenge)
			}
			authError(w, http.StatusUnauthorized)
			return
		}
		// Cookie mutations require a validated Origin. Header-authenticated CLI
		// clients retain their existing originless contract.
		if r.Header.Get("Authorization") == "" && origin == "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
			authError(w, http.StatusForbidden)
			return
		}
		permission := s.Permissions[pattern]
		r = r.WithContext(WithPrincipal(r.Context(), p))
		if !p.Allows(permission) {
			info, _ := r.Context().Value(auditKey{}).(auditInfo)
			info.reason = "missing_permission"
			event := "permission.denied"
			if p.CredentialType == credentialOAuth {
				event = "oauth.permission.denied"
				if challenge := s.oauthChallenge(r.Context(), r.URL.Path, "insufficient_scope", string(permission)); challenge != "" && permission != "" {
					w.Header().Set("WWW-Authenticate", challenge)
				}
			}
			s.Store.audit(context.WithValue(r.Context(), auditKey{}, info), event, p.UserID, string(permission))
			authError(w, http.StatusForbidden)
			return
		}
		protected, ok := s.secretCapabilities(w, r, pattern, p)
		if !ok {
			return
		}
		if s.Changes != nil {
			protected = s.Changes.actorContext(protected, p)
		}
		ctx, cancel := context.WithCancel(WithPrincipal(protected, p))
		defer cancel()
		// Streams and slow requests cannot retain permissions after revocation.
		// Requests finishing within one interval never start a goroutine.
		needsSecrets := r.Header.Get(secretAccessHeader) == "reveal" || rawSecretAccess(r, pattern)
		path := r.URL.Path
		stop := recheckEvery(ctx, revocationInterval, func() bool {
			current, err := s.authenticate(ctx, path, secret, kind)
			if err != nil || !current.Allows(permission) || needsSecrets && !current.Allows(SecretsRead) {
				cancel()
				return false
			}
			return true
		})
		defer stop()
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

const revocationInterval = time.Second

// recheckEvery calls check after each interval until it returns false, ctx ends
// or the returned function is called. Checks never overlap.
func recheckEvery(ctx context.Context, interval time.Duration, check func() bool) func() {
	var mu sync.Mutex
	var timer *time.Timer
	stopped := false
	mu.Lock()
	timer = time.AfterFunc(interval, func() {
		if ctx.Err() != nil || !check() {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !stopped {
			timer.Reset(interval)
		}
	})
	mu.Unlock()
	return func() {
		mu.Lock()
		defer mu.Unlock()
		stopped = true
		timer.Stop()
	}
}

// reservedOAuthPath keeps OAuth and resource paths out of the static UI
// fallback, so a wrong method or a disabled server never serves index.html.
func (s *Server) reservedOAuthPath(path string) bool {
	if s.Authorization == nil {
		return false
	}
	if _, ok := s.resourceFor(path); ok {
		return true
	}
	return strings.HasPrefix(path, "/oauth/") || strings.HasPrefix(path, "/.well-known/oauth-")
}

func authError(w http.ResponseWriter, status int) {
	message := http.StatusText(status)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, map[string]string{"error": message})
}

func respond(w http.ResponseWriter, value any, err error) {
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrInvalid):
			status = http.StatusBadRequest
		case errors.Is(err, ErrUnauthorized):
			status = http.StatusUnauthorized
		case errors.Is(err, ErrForbidden):
			status = http.StatusForbidden
		case errors.Is(err, ErrConflict):
			status = http.StatusConflict
		case errors.Is(err, sql.ErrNoRows):
			status = http.StatusNotFound
		}
		authError(w, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.MarshalWrite(w, value)
}

func decode(r *http.Request, w http.ResponseWriter, out any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if json.UnmarshalRead(r.Body, out) != nil {
		authError(w, http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) Register(mux *http.ServeMux) {
	if s.Passwords != nil {
		s.registerPasswords(mux, s.Passwords)
	}
	register := func(pattern string, permission Permission, handler http.HandlerFunc) {
		if s.Permissions == nil {
			s.Permissions = make(map[string]Permission)
		}
		s.Permissions[pattern] = permission
		mux.HandleFunc(pattern, handler)
	}
	s.registerProxyCredentials(register)
	s.registerGroups(register)
	s.registerTrafficAccess(register)
	s.registerResources(register)
	s.registerUsage(register)
	s.registerSessions(register)
	s.registerRoles(register)
	s.registerSessionRestore(register)
	s.registerOAuth(mux, register)
	if s.Changes == nil {
		s.Changes = &ConfigurationChanges{server: s, identity: configchange.New(s.Store.db)}
	}
	s.registerConfigurationChanges(register)
	s.registerPasskeys(mux, register)
	s.registerAuthorizationServer(mux, register)
	register("GET /api/v2/auth/me", IdentityRead, func(w http.ResponseWriter, r *http.Request) {
		p, _ := FromContext(r.Context())
		respond(w, p, nil)
	})
	register("GET /api/v2/auth/permissions", IdentityRead, func(w http.ResponseWriter, _ *http.Request) {
		respond(w, permission.Catalog(), nil)
	})
	register("GET /api/v2/auth/users", UsersManage, func(w http.ResponseWriter, r *http.Request) {
		users, err := s.Store.Users(r.Context())
		respond(w, users, err)
	})
	register("GET /api/v2/auth/users/{id}", UsersManage, func(w http.ResponseWriter, r *http.Request) {
		u, err := s.Store.User(r.Context(), r.PathValue("id"))
		respond(w, u, err)
	})
	register("POST /api/v2/auth/users", UsersManage, func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Login string `json:"login"`
			Role  string `json:"role"`
		}
		if !decode(r, w, &request) {
			return
		}
		p, _ := FromContext(r.Context())
		u, enrollment, err := s.Store.CreateUser(r.Context(), p.UserID, request.Login, request.Role, false)
		respond(w, struct {
			User       User             `json:"user"`
			Enrollment IssuedCredential `json:"enrollment"`
		}{u, enrollment}, err)
	})
	register("PUT /api/v2/auth/users/{id}", UsersManage, func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Login    string `json:"login"`
			Role     string `json:"role"`
			Disabled bool   `json:"disabled"`
		}
		if !decode(r, w, &request) {
			return
		}
		p, _ := FromContext(r.Context())
		err := s.Store.UpdateUser(r.Context(), p.UserID, r.PathValue("id"), request.Login, request.Role, request.Disabled)
		if s.Proxy != nil {
			if reloadErr := s.Proxy.Reload(); err == nil {
				err = reloadErr
			}
		}
		respond(w, struct{}{}, err)
	})
	register("DELETE /api/v2/auth/users/{id}", UsersManage, func(w http.ResponseWriter, r *http.Request) {
		p, _ := FromContext(r.Context())
		err := s.Store.DeleteUser(r.Context(), p.UserID, r.PathValue("id"))
		if s.Proxy != nil {
			if reloadErr := s.Proxy.Reload(); err == nil {
				err = reloadErr
			}
		}
		respond(w, struct{}{}, err)
	})
	register("POST /api/v2/auth/users/{id}/enrollment", UsersManage, func(w http.ResponseWriter, r *http.Request) {
		p, _ := FromContext(r.Context())
		enrollment, err := s.Store.ResetEnrollment(r.Context(), p.UserID, r.PathValue("id"))
		if s.Proxy != nil {
			if reloadErr := s.Proxy.Reload(); err == nil {
				err = reloadErr
			}
		}
		respond(w, enrollment, err)
	})
	register("GET /api/v2/auth/tokens", TokensOwn, func(w http.ResponseWriter, r *http.Request) {
		p, _ := FromContext(r.Context())
		owner := r.URL.Query().Get("owner")
		if owner == "" {
			owner = p.UserID
		}
		if owner != p.UserID && !p.Allows(TokensManage) {
			authError(w, http.StatusForbidden)
			return
		}
		tokens, err := s.Store.Credentials(r.Context(), owner)
		respond(w, tokens, err)
	})
	register("POST /api/v2/auth/tokens", TokensOwn, func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Owner     string       `json:"owner"`
			Scopes    []Permission `json:"scopes"`
			ExpiresAt int64        `json:"expiresAt"`
			Name      string       `json:"name"`
			Note      string       `json:"note"`
		}
		if !decode(r, w, &request) {
			return
		}
		p, _ := FromContext(r.Context())
		if request.Owner == "" {
			request.Owner = p.UserID
		}
		token, err := s.Store.IssueLabeledToken(r.Context(), p, request.Owner, request.Scopes, request.ExpiresAt, TokenLabels{Name: request.Name, Note: request.Note})
		respond(w, token, err)
	})
	register("DELETE /api/v2/auth/tokens/{id}", TokensOwn, func(w http.ResponseWriter, r *http.Request) {
		p, _ := FromContext(r.Context())
		respond(w, struct{}{}, s.Store.Revoke(r.Context(), p, r.PathValue("id")))
	})
	register("PATCH /api/v2/auth/tokens/{id}", TokensOwn, func(w http.ResponseWriter, r *http.Request) {
		var labels TokenLabels
		if !decode(r, w, &labels) {
			return
		}
		p, _ := FromContext(r.Context())
		out, err := s.Store.UpdateTokenLabels(r.Context(), p, r.PathValue("id"), labels)
		respond(w, out, err)
	})
	register("POST /api/v2/auth/tokens/{id}/rotate", TokensOwn, func(w http.ResponseWriter, r *http.Request) {
		p, _ := FromContext(r.Context())
		out, err := s.Store.RotateToken(r.Context(), p, r.PathValue("id"))
		respond(w, out, err)
	})
	s.registerSecurityAudit(register)
	register("GET /api/v2/auth/events", SecurityRead, func(w http.ResponseWriter, r *http.Request) {
		events, err := s.Store.Events(r.Context())
		respond(w, events, err)
	})
	register("POST /api/v2/auth/password/enrollment", IdentityRead, func(w http.ResponseWriter, r *http.Request) {
		p, _ := FromContext(r.Context())
		if p.CredentialType != "session" {
			authError(w, http.StatusForbidden)
			return
		}
		out, err := s.Store.StartPasswordChange(r.Context(), p)
		if s.Proxy != nil {
			if reloadErr := s.Proxy.Reload(); err == nil {
				err = reloadErr
			}
		}
		respond(w, out, err)
	})
	register("DELETE /api/v2/auth/session", IdentityRead, func(w http.ResponseWriter, r *http.Request) {
		secret, kind := credentials(r)
		if kind != "session" {
			authError(w, http.StatusForbidden)
			return
		}
		err := s.Store.logout(r.Context(), secret)
		if err == nil {
			clearSessionCookie(w, r)
		}
		respond(w, struct{}{}, err)
	})
}
