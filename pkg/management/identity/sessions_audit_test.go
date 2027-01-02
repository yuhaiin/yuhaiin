package identity

import (
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
)

func TestAuditSessionAuthenticationMethodComesFromCredential(t *testing.T) {
	s := testStore(t)
	u := testUser(t, s, "sso-user", ReadOnly)
	tx, err := s.DB.Write().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	issued, err := IssueCredential(t.Context(), tx, u.ID, "session", nil, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err = saveSessionInfo(t.Context(), tx, issued.ID, SessionInfo{Method: "oidc-enterprise"}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	p, err := s.Authenticate(t.Context(), issued.Secret, "session")
	if err != nil || p.AuthMethod != "oidc-enterprise" {
		t.Fatalf("principal=%+v err=%v", p, err)
	}
	s.Audit.Write(WithPrincipal(t.Context(), p), "session.inspected", u.ID, "sessions")
	page, err := s.Audit.Page(t.Context(), audit.Query{Event: "session.inspected"})
	if err != nil || len(page.Items) != 1 || page.Items[0].AuthMethod != "oidc-enterprise" {
		t.Fatalf("audit=%+v err=%v", page, err)
	}
}
