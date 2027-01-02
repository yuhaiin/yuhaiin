package auth

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

func (s *Server) registerSessions(register func(string, permission.Permission, http.HandlerFunc)) {
	register("GET /api/v2/auth/sessions", permission.IdentityRead, func(w http.ResponseWriter, r *http.Request) {
		p, _ := identity.FromContext(r.Context())
		out, err := s.Store.Sessions(r.Context(), p)
		respond(w, out, err)
	})
	register("DELETE /api/v2/auth/sessions/{id}", permission.IdentityRead, func(w http.ResponseWriter, r *http.Request) {
		p, _ := identity.FromContext(r.Context())
		respond(w, struct{}{}, s.Store.RevokeSession(r.Context(), p, r.PathValue("id")))
	})
}

func sessionContext(r *http.Request, method string) context.Context {
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	// Forwarded headers are untrusted. Store only the actual socket peer.
	return identity.WithSession(r.Context(), identity.SessionInfo{
		UserAgent:  strings.ToValidUTF8(r.UserAgent()[:min(len(r.UserAgent()), 512)], ""),
		RemoteAddr: peer.Addr().Unmap().String(), Method: method,
	})
}
