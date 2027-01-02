package identity

import (
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

func BenchmarkManagementAuthenticate(b *testing.B) {
	s := testStore(b)
	u, _, err := s.CreateUser(b.Context(), "local", "benchmark", Admin, false)
	if err != nil {
		b.Fatal(err)
	}
	if _, err = s.DB.Write().ExecContext(b.Context(), `UPDATE management_users SET credential='benchmark-only-record' WHERE id=?`, u.ID); err != nil {
		b.Fatal(err)
	}
	token, err := s.IssueToken(b.Context(), Principal{UserID: u.ID, Permissions: RolePermissions(Admin)}, u.ID, []permission.Permission{permission.NodesRead}, 0)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err = s.Authenticate(b.Context(), token.Secret, "token"); err != nil {
			b.Fatal(err)
		}
	}
}
