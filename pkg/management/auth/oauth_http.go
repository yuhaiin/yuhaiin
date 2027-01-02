package auth

import (
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/oidclogin"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

// This page sends only a one-use completion proof to the initiating trusted UI.
// A separate POST must also prove possession of the start secret. No session or
// provider access token appears in a URL, page, storage or window message.
var oauthCallbackPage = template.Must(template.New("oauth").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>OAuth</title><p>Return to the application to finish signing in. You may close this window.</p><script nonce="{{.Nonce}}">if(window.opener){window.opener.postMessage({type:"yuhaiin-oauth",state:{{.State}},completion:{{.Completion}},failed:{{.Failed}}},{{.Origin}});window.close();}</script></html>`))

func (s *Server) registerOAuth(mux *http.ServeMux, register func(string, permission.Permission, http.HandlerFunc)) {
	if s.OAuth == nil {
		s.OAuth = oidclogin.New(s.Store)
	}
	if s.public == nil {
		s.public = make(map[string]bool)
	}
	public := func(pattern string, handler http.HandlerFunc) {
		s.public[pattern] = true
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			peer, _ := netip.ParseAddrPort(r.RemoteAddr)
			if s.Passwords != nil && !s.Passwords.Limiter.Allow(peer.Addr().Unmap().String()) {
				authError(w, http.StatusTooManyRequests)
				return
			}
			handler(w, r)
		})
	}
	public("GET /api/v2/auth/oauth/providers", func(w http.ResponseWriter, r *http.Request) {
		providers, err := s.OAuth.Providers(r.Context())
		out := []string{}
		for _, p := range providers {
			if p.Active() {
				out = append(out, p.Provider)
			}
		}
		if r.URL.Query().Get("details") == "1" {
			type publicProvider struct {
				Provider string `json:"provider"`
				Name     string `json:"name"`
			}
			details := []publicProvider{}
			for _, p := range providers {
				if p.Active() {
					details = append(details, publicProvider{p.Provider, p.Name})
				}
			}
			respond(w, details, err)
			return
		}
		respond(w, out, err)
	})
	register("GET /api/v2/auth/oauth/settings", permission.SecurityRead, func(w http.ResponseWriter, r *http.Request) {
		if _, err := sessionPrincipal(r); err != nil {
			respond(w, nil, err)
			return
		}
		out, err := s.OAuth.Providers(r.Context())
		respond(w, out, err)
	})
	register("PUT /api/v2/auth/oauth/settings/{provider}", permission.SecurityWrite, func(w http.ResponseWriter, r *http.Request) {
		actor, err := sessionPrincipal(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		var p oidclogin.Provider
		if !decode(r, w, &p) {
			return
		}
		p.Provider = r.PathValue("provider")
		if !oidclogin.ValidConfiguration(p) {
			respond(w, nil, management.ErrInvalid)
			return
		}
		if p.IsOIDC() && p.Active() {
			if _, err := s.OAuth.DiscoverOIDC(r.Context(), p); err != nil {
				respond(w, nil, err)
				return
			}
		}
		err = s.OAuth.SaveProvider(r.Context(), actor.UserID, p)
		if err == nil {
			s.OAuth.Invalidate(p.Provider)
		}
		respond(w, struct{}{}, err)
	})
	register("DELETE /api/v2/auth/oauth/settings/{provider}", permission.SecurityWrite, func(w http.ResponseWriter, r *http.Request) {
		actor, err := sessionPrincipal(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		err = s.OAuth.DeleteProvider(r.Context(), actor.UserID, r.PathValue("provider"))
		if err == nil {
			s.OAuth.Invalidate(r.PathValue("provider"))
		}
		respond(w, struct{}{}, err)
	})
	register("POST /api/v2/auth/oidc/settings", permission.SecurityWrite, func(w http.ResponseWriter, r *http.Request) {
		actor, err := sessionPrincipal(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		var p oidclogin.Provider
		if !decode(r, w, &p) {
			return
		}
		if p.Provider == "" {
			p.Provider = "oidc-" + uuid.New().String()
			if callback, err := url.Parse(p.RedirectURL); err == nil && (callback.Path == "" || callback.Path == "/") {
				callback.Path = "/api/v2/auth/oauth/" + p.Provider + "/callback"
				p.RedirectURL = callback.String()
			}
		}
		p.RedirectURL = strings.ReplaceAll(p.RedirectURL, "{provider}", p.Provider)
		if !p.IsOIDC() || !oidclogin.ValidProvider(p.Provider) {
			respond(w, nil, management.ErrInvalid)
			return
		}
		p.Revision = 0
		if !oidclogin.ValidConfiguration(p) {
			respond(w, nil, management.ErrInvalid)
			return
		}
		if p.Active() {
			if _, err := s.OAuth.DiscoverOIDC(r.Context(), p); err != nil {
				respond(w, nil, err)
				return
			}
		}
		err = s.OAuth.SaveProvider(r.Context(), actor.UserID, p)
		s.OAuth.Invalidate(p.Provider)
		if err != nil {
			respond(w, nil, err)
			return
		}
		saved, err := s.OAuth.Provider(r.Context(), p.Provider)
		respond(w, oidclogin.PublicProvider(saved), err)
	})
	register("GET /api/v2/auth/oauth/settings/{provider}/status", permission.SecurityRead, func(w http.ResponseWriter, r *http.Request) {
		p, err := s.OAuth.Provider(r.Context(), r.PathValue("provider"))
		if err != nil {
			respond(w, nil, err)
			return
		}
		ready := p.Active()
		if ready && p.IsOIDC() {
			_, err = s.OAuth.DiscoverOIDC(r.Context(), p)
			ready = err == nil
		}
		respond(w, struct {
			Enabled  bool   `json:"enabled"`
			Ready    bool   `json:"ready"`
			Revision uint64 `json:"revision"`
		}{p.Active(), ready, p.Revision}, nil)
	})
	start := func(link bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			origin, err := s.oauthOrigin(r)
			if err != nil {
				authError(w, http.StatusForbidden)
				return
			}
			var actor identity.Principal
			if link {
				actor, err = sessionPrincipal(r)
				if err != nil {
					respond(w, nil, err)
					return
				}
			}
			p, err := s.OAuth.Provider(r.Context(), r.PathValue("provider"))
			if err != nil {
				authError(w, http.StatusBadRequest)
				return
			}
			out, err := s.OAuth.Start(r.Context(), p, origin, actor)
			respond(w, out, err)
		}
	}
	public("POST /api/v2/auth/oauth/{provider}/start", start(false))
	register("POST /api/v2/auth/oauth/{provider}/link", permission.IdentityRead, start(true))
	public("GET /api/v2/auth/oauth/{provider}/callback", func(w http.ResponseWriter, r *http.Request) {
		state := r.URL.Query().Get("state")
		f, err := s.OAuth.Claim(r.PathValue("provider"), state)
		if err != nil {
			respond(w, nil, err)
			return
		}
		completion := ""
		if r.URL.Query().Get("error") == "" {
			completion, err = s.OAuth.Callback(r.Context(), state, f, r.URL.Query().Get("code"))
		}
		nonce := oidclogin.Random()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = oauthCallbackPage.Execute(w, struct {
			Nonce, State, Completion, Origin string
			Failed                           bool
		}{nonce, state, completion, f.Origin, err != nil || completion == ""})
	})
	public("POST /api/v2/auth/oauth/{provider}/complete", func(w http.ResponseWriter, r *http.Request) {
		origin, err := s.oauthOrigin(r)
		if err != nil {
			authError(w, http.StatusForbidden)
			return
		}
		var request struct {
			State      string `json:"state"`
			Secret     string `json:"secret"`
			Completion string `json:"completion"`
		}
		if !decode(r, w, &request) {
			return
		}
		f, err := s.OAuth.Finish(r.PathValue("provider"), request.State, request.Secret, request.Completion, origin)
		if err != nil {
			respond(w, nil, err)
			return
		}
		var actor identity.Principal
		if f.Owner != "" {
			secret, kind := credentials(r)
			actor, err = s.Store.Authenticate(r.Context(), secret, kind)
			if err != nil {
				respond(w, nil, err)
				return
			}
		}
		out, err := s.OAuth.Complete(sessionContext(r, f.Provider.Provider), f, f.Identity, actor)
		if err == nil && out != nil {
			setSessionCookie(w, r, *out)
		}
		respond(w, out, err)
	})
	register("GET /api/v2/auth/oauth/links", permission.IdentityRead, func(w http.ResponseWriter, r *http.Request) {
		actor, err := sessionPrincipal(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		out, err := s.OAuth.Links(r.Context(), actor.UserID)
		respond(w, out, err)
	})
	register("DELETE /api/v2/auth/oauth/links/{provider}", permission.IdentityRead, func(w http.ResponseWriter, r *http.Request) {
		actor, err := sessionPrincipal(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		respond(w, struct{}{}, s.OAuth.Unlink(r.Context(), actor, r.PathValue("provider")))
	})
}
