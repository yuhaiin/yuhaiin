package identity

import (
	"path/filepath"
	"testing"
	"time"

	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
)

// testStore mirrors identitytest, which this package cannot import. It opens an empty identity store.
func testStore(t testing.TB) *Store {
	t.Helper()
	db, err := storagesqlite.OpenManagement(t.Context(), filepath.Join(t.TempDir(), "management.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewStore(db.DB())
}

// testUser creates an enrolled user.
// Store-only tests use a placeholder verifier. Password tests enroll real
// credentials through the independent Web Crypto client implementation.
func testUser(t testing.TB, s *Store, login, role string) User {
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

// principal is u signed in with the full permissions of its role.
func principal(u User) Principal {
	return Principal{UserID: u.ID, CredentialType: "session", Permissions: RolePermissions(u.Role)}
}

// testSession signs u in.
func testSession(t testing.TB, s *Store, u User) IssuedCredential {
	t.Helper()
	tx, err := s.DB.Write().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	out, err := IssueCredential(t.Context(), tx, u.ID, "session", nil, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return out
}
