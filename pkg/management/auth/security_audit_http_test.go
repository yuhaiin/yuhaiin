package auth

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/identitytest"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

func TestAuditSettingsScopesConflictSecretAndFailureRollback(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	p := identitytest.Principal(admin)
	cfg, err := s.Audit.Settings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Endpoint = "https://siem.example/private-webhook-proof"
	cfg.ForwardEnabled = true
	saved, err := s.Audit.SaveSettings(identity.WithPrincipal(t.Context(), p), auditAuthorizer(p, permission.SecurityWrite, permission.SecretsManage), audit.SettingsRequest{Settings: cfg, Token: "private-siem-token"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(saved)
	events, _ := s.Audit.Events(t.Context())
	auditJSON, _ := json.Marshal(events)
	if !saved.TokenConfigured || (strings.Contains(string(encoded)+string(auditJSON), "private-siem-token") || strings.Contains(string(encoded)+string(auditJSON), "private-webhook-proof")) {
		t.Fatal("secret exposed in settings or ledger")
	}
	limited := p
	limited.Permissions = []permission.Permission{permission.SecurityWrite}
	if _, err = s.Audit.SaveSettings(identity.WithPrincipal(t.Context(), limited), auditAuthorizer(limited, permission.SecurityWrite, permission.SecretsManage), audit.SettingsRequest{Settings: saved, Token: "private-siem-token"}); !errors.Is(err, management.ErrForbidden) {
		t.Fatalf("equal secret oracle: %v", err)
	}
	if _, err = s.Audit.SaveSettings(t.Context(), auditAuthorizer(p, permission.SecurityWrite), audit.SettingsRequest{Settings: cfg}); !errors.Is(err, management.ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	if _, err = s.DB.Write().ExecContext(t.Context(), `CREATE TRIGGER audit_break BEFORE INSERT ON management_security_events BEGIN SELECT RAISE(FAIL,'test audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	changed := saved
	changed.MaxAgeDays = 30
	if _, err = s.Audit.SaveSettings(identity.WithPrincipal(t.Context(), p), auditAuthorizer(p, permission.SecurityWrite, permission.SecretsManage), audit.SettingsRequest{Settings: changed}); err == nil {
		t.Fatal("change succeeded without durable audit")
	}
	current, _ := s.Audit.Settings(t.Context())
	if current.Revision != saved.Revision || current.MaxAgeDays != saved.MaxAgeDays {
		t.Fatal("unaudited settings committed")
	}
	if _, err = s.Audit.Export(identity.WithPrincipal(t.Context(), p), auditAuthorizer(p, permission.SecurityExport), audit.Query{}); err == nil {
		t.Fatal("export succeeded without durable authorization")
	}
	if _, err = s.Audit.Export(t.Context(), auditAuthorizer(limited, permission.SecurityExport), audit.Query{}); !errors.Is(err, management.ErrForbidden) {
		t.Fatalf("export scope: %v", err)
	}
}

func TestAuditOutboxFailureRollsBackRoleChange(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	if _, err := s.DB.Write().ExecContext(t.Context(), `UPDATE management_audit_settings SET forward_enabled=1,forward_endpoint='https://siem.example/events',outbox_limit=64 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Write().ExecContext(t.Context(), `CREATE TRIGGER outbox_break BEFORE INSERT ON management_audit_outbox BEGIN SELECT RAISE(FAIL,'test outbox failure'); END`); err != nil {
		t.Fatal(err)
	}
	p := identitytest.Principal(admin)
	ctx := identity.WithPrincipal(audit.WithLog(t.Context(), s.Audit), p)
	if _, err := s.SaveRole(ctx, p, identity.Role{Name: "unaudited", Permissions: []permission.Permission{permission.NodesRead}}); err == nil {
		t.Fatal("role persisted without audit outbox")
	}
	var count int
	if err := s.DB.Read().QueryRowContext(t.Context(), `SELECT count(*) FROM management_roles`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("role count=%d err=%v", count, err)
	}
	status, _ := s.Audit.Status(t.Context())
	if status.LocalWriteFailures != "1" {
		t.Fatalf("failure counter %+v", status)
	}
}

func TestAuditHTTPExportPermissionAndQuery(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	p := identitytest.Principal(admin)
	full, err := s.IssueToken(t.Context(), p, admin.ID, []permission.Permission{permission.SecurityRead, permission.SecurityExport}, 0)
	if err != nil {
		t.Fatal(err)
	}
	read, err := s.IssueToken(t.Context(), p, admin.ID, []permission.Permission{permission.SecurityRead}, 0)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server := &Server{Store: s}
	server.Register(mux)
	handler := server.Wrap(mux)
	for _, tc := range []struct {
		path, token string
		code        int
	}{{"/events/page?limit=1", read.Secret, 200}, {"/events/export", read.Secret, 403}, {"/events/export?limit=1", full.Secret, 200}, {"/events/page?from=no", full.Secret, 400}, {"/events/status", read.Secret, 200}} {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/api/v2/auth"+tc.path, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Fatalf("%s status=%d body=%s", tc.path, w.Code, w.Body.String())
		}
		if tc.code == 200 && strings.Contains(tc.path, "export") && !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
			t.Fatal("missing download header")
		}
	}
}
