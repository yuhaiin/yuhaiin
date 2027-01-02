package auth

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strconv"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

func auditHTTPQuery(r *http.Request) (audit.Query, error) {
	v := r.URL.Query()
	q := audit.Query{Cursor: v.Get("cursor"), Event: v.Get("event"), ActorID: v.Get("actorId"), SubjectID: v.Get("subjectId"), Result: v.Get("result"), AuthMethod: v.Get("authMethod"), Reason: v.Get("reason"), Search: v.Get("search")}
	var err error
	if value := v.Get("limit"); value != "" {
		q.Limit, err = strconv.Atoi(value)
		if err != nil {
			return q, management.ErrInvalid
		}
	}
	if value := v.Get("from"); value != "" {
		q.From, err = strconv.ParseInt(value, 10, 64)
		if err != nil {
			return q, management.ErrInvalid
		}
	}
	if value := v.Get("to"); value != "" {
		q.To, err = strconv.ParseInt(value, 10, 64)
		if err != nil {
			return q, management.ErrInvalid
		}
	}
	return q, nil
}

// auditAuthorizer requires p to still hold every permission when it writes.
func auditAuthorizer(p identity.Principal, permissions ...permission.Permission) audit.Authorizer {
	return func(ctx context.Context, tx *sql.Tx) (string, error) {
		actor, err := identity.FreshActor(ctx, tx, p)
		if err != nil || slices.ContainsFunc(permissions, func(v permission.Permission) bool { return !actor.Allows(v) }) {
			return "", management.ErrForbidden
		}
		return actor.UserID, nil
	}
}

func (s *Server) registerSecurityAudit(register func(string, permission.Permission, http.HandlerFunc)) {
	register("GET /api/v2/auth/events/page", permission.SecurityRead, func(w http.ResponseWriter, r *http.Request) {
		q, err := auditHTTPQuery(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		out, err := s.Store.Audit.Page(r.Context(), q)
		respond(w, out, err)
	})
	register("GET /api/v2/auth/events/export", permission.SecurityExport, func(w http.ResponseWriter, r *http.Request) {
		q, err := auditHTTPQuery(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		p, _ := identity.FromContext(r.Context())
		out, err := s.Store.Audit.Export(r.Context(), auditAuthorizer(p, permission.SecurityExport), q)
		if err == nil {
			w.Header().Set("Content-Disposition", `attachment; filename="management-security-audit.json"`)
		}
		respond(w, out, err)
	})
	register("GET /api/v2/auth/events/settings", permission.SecurityRead, func(w http.ResponseWriter, r *http.Request) {
		out, err := s.Store.Audit.Settings(r.Context())
		respond(w, out, err)
	})
	register("PUT /api/v2/auth/events/settings", permission.SecurityWrite, func(w http.ResponseWriter, r *http.Request) {
		var in audit.SettingsRequest
		if !decode(r, w, &in) {
			return
		}
		p, _ := identity.FromContext(r.Context())
		permissions := []permission.Permission{permission.SecurityWrite}
		if in.Token != "" || in.ClearToken || in.Endpoint != "" || in.ClearEndpoint {
			permissions = append(permissions, permission.SecretsManage)
		}
		out, err := s.Store.Audit.SaveSettings(r.Context(), auditAuthorizer(p, permissions...), in)
		respond(w, out, err)
	})
	register("GET /api/v2/auth/events/status", permission.SecurityRead, func(w http.ResponseWriter, r *http.Request) {
		out, err := s.Store.Audit.Status(r.Context())
		respond(w, out, err)
	})
}
