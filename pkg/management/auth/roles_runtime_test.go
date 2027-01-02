package auth

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/identitytest"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/management/webcryptotest"
)

func TestRoleRemovalCancelsActiveManagementRequest(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	user := identitytest.User(t, s, "auditor", identity.NoManagement)
	a := identitytest.Principal(admin)
	role, err := s.SaveRole(t.Context(), a, identity.Role{Name: "Auditor", Permissions: []permission.Permission{permission.SecurityRead}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssignRoles(t.Context(), a, user.ID, 0, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	session := identitytest.Session(t, s, user)
	entered, done := make(chan struct{}), make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v2/auth/events", func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
		w.WriteHeader(http.StatusNoContent)
	})
	server := &Server{Store: s, Permissions: map[string]permission.Permission{"GET /api/v2/auth/events": permission.SecurityRead}}
	r := httptest.NewRequest("GET", "/api/v2/auth/events", nil)
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Authorization", "Session "+session.Secret)
	go func() { server.Wrap(mux).ServeHTTP(httptest.NewRecorder(), r); close(done) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not enter")
	}
	if _, err := s.AssignRoles(t.Context(), a, user.ID, 1, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("request retained removed role permissions")
	}
}

func TestPasswordChangePreservesLastAdminUntilAtomicReplacement(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	session := identitytest.Session(t, s, admin)
	actor, err := s.Authenticate(t.Context(), session.Secret, "session")
	if err != nil {
		t.Fatal(err)
	}
	ctx := identity.WithPrincipal(t.Context(), actor)
	if _, err := s.ResetEnrollment(ctx, actor.UserID, actor.UserID); !errors.Is(err, management.ErrConflict) {
		t.Fatal("HTTP reset removed the last local administrator", err)
	}
	p, err := identity.NewPasswordService(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	before, err := p.Parameters(t.Context(), admin.Login)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.StartPasswordChange(ctx, actor)
	if err != nil {
		t.Fatal(err)
	}
	after, err := p.Parameters(t.Context(), admin.Login)
	if err != nil || after.Salt != before.Salt {
		t.Fatal("abandoning a draft invalidates the current password", err)
	}
	if _, err := s.Authenticate(t.Context(), session.Secret, "session"); err != nil {
		t.Fatal("pending change revoked the last admin", err)
	}
	parameters, err := p.EnrollmentParameters(t.Context(), pending.Secret)
	if err != nil || parameters.Salt == before.Salt {
		t.Fatal("replacement did not use independent client salt", err)
	}
	credential := webcryptotest.Derive(t, "replacement password", parameters.Salt, parameters.Iterations, parameters.Bytes)
	if err := p.Enroll(t.Context(), pending.Secret, credential); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(t.Context(), session.Secret, "session"); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatal("password replacement retained an old session", err)
	}
	if _, err := p.Login(t.Context(), admin.Login, credential); err != nil {
		t.Fatal("replacement admin cannot log in", err)
	}
	if err := p.Enroll(t.Context(), pending.Secret, credential); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatal("password-change capability replayed", err)
	}
}

func TestReadOnlyUserCanChangeOwnPasswordWithoutUsersManage(t *testing.T) {
	s := identitytest.Store(t)
	u := identitytest.User(t, s, "reader", identity.ReadOnly)
	session := identitytest.Session(t, s, u)
	actor, err := s.Authenticate(t.Context(), session.Secret, "session")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartPasswordChange(identity.WithPrincipal(t.Context(), actor), actor); err != nil {
		t.Fatal("own password change requires user administration", err)
	}
}
