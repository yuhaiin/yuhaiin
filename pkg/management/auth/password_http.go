package auth

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
)

func (s *Server) registerPasswords(mux *http.ServeMux, p *identity.PasswordService) {
	s.public = make(map[string]bool)
	register := func(pattern string, handler http.HandlerFunc) {
		s.public[pattern] = true
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			peer, _ := netip.ParseAddrPort(r.RemoteAddr)
			if !p.Limiter.Allow(peer.Addr().Unmap().String()) {
				authError(w, http.StatusTooManyRequests)
				return
			}
			handler(w, r)
		})
	}
	register("POST /api/v2/auth/parameters", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Login string `json:"login"`
		}
		if !decode(r, w, &request) {
			return
		}
		out, err := p.Parameters(r.Context(), request.Login)
		respond(w, out, err)
	})
	register("GET /api/v2/auth/setup", func(w http.ResponseWriter, r *http.Request) {
		out, err := s.Store.InitializationStatus(r.Context())
		respond(w, out, err)
	})
	register("GET /api/v2/management", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, struct {
			Authentication string   `json:"authentication"`
			Features       []string `json:"features"`
		}{"local-users", []string{"custom-roles", "secret-isolation", "oidc", "security-audit"}}, nil)
	})
	register("POST /api/v2/auth/setup/parameters", func(w http.ResponseWriter, r *http.Request) {
		out, err := p.InitializationParameters(r.Context(), initializationSecret(r))
		respond(w, out, err)
	})
	register("POST /api/v2/auth/setup", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Login            string `json:"login"`
			ClientCredential string `json:"clientCredential"`
		}
		if !decode(r, w, &request) {
			return
		}
		respond(w, struct{}{}, p.CompleteInitialization(r.Context(), initializationSecret(r), request.Login, request.ClientCredential))
	})
	register("POST /api/v2/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Login            string `json:"login"`
			ClientCredential string `json:"clientCredential"`
		}
		if !decode(r, w, &request) {
			return
		}
		out, err := p.Login(sessionContext(r, "password"), request.Login, request.ClientCredential)
		if err == nil {
			setSessionCookie(w, r, out)
		}
		respond(w, out, err)
	})
	register("POST /api/v2/auth/enrollment/parameters", func(w http.ResponseWriter, r *http.Request) {
		out, err := p.EnrollmentParameters(r.Context(), enrollmentSecret(r))
		respond(w, out, err)
	})
	register("POST /api/v2/auth/enrollment", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ClientCredential string `json:"clientCredential"`
		}
		if !decode(r, w, &request) {
			return
		}
		respond(w, struct{}{}, p.Enroll(r.Context(), enrollmentSecret(r), request.ClientCredential))
	})
}

func initializationSecret(r *http.Request) string {
	scheme, secret, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Setup") || r.URL.Query().Has("token") {
		return ""
	}
	return secret
}

func enrollmentSecret(r *http.Request) string {
	scheme, secret, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Enrollment") || r.URL.Query().Has("token") || len(secret) != 46 {
		return ""
	}
	return secret
}
