// Package identitytest provides identities for tests of packages built on
// pkg/management/identity.
package identitytest

import (
	"path/filepath"
	"testing"
	"time"

	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
)

// Store opens an empty identity store.
func Store(t testing.TB) *identity.Store {
	t.Helper()
	db, err := storagesqlite.OpenManagement(t.Context(), filepath.Join(t.TempDir(), "management.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return identity.NewStore(db.DB())
}

// User creates an enrolled user.
// Store-only tests use a placeholder verifier. Password tests enroll real
// credentials through the independent Web Crypto client implementation.
func User(t testing.TB, s *identity.Store, login, role string) identity.User {
	t.Helper()
	u, _, err := s.CreateUser(t.Context(), "test", login, role, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Write().ExecContext(t.Context(), `UPDATE management_users SET credential='test-only-record' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	u.Enrolled = true
	return u
}

// Principal is u signed in with the full permissions of its role.
func Principal(u identity.User) identity.Principal {
	return identity.Principal{UserID: u.ID, CredentialType: "session", Permissions: identity.RolePermissions(u.Role)}
}

// Session signs u in.
func Session(t testing.TB, s *identity.Store, u identity.User) identity.IssuedCredential {
	t.Helper()
	tx, err := s.DB.Write().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	out, err := identity.IssueCredential(t.Context(), tx, u.ID, "session", nil, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return out
}
