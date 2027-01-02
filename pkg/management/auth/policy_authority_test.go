package auth

import (
	"errors"
	"testing"
	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/contract/resource"
	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/identitytest"
	"github.com/Asutorufa/yuhaiin/pkg/management/oidclogin"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/management/traffic"
)

// Policy writes check the actor's current authority inside their own
// transaction, so permissions captured before a demotion cannot be used.
func TestPolicyWritesRecheckCurrentAuthority(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	operator := identitytest.User(t, s, "operator", identity.NoManagement)
	proxy, err := traffic.NewProxyCredentials(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	access, err := traffic.NewAccessPolicies(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	resources, err := traffic.NewResourcePolicies(t.Context(), s, proxy, access.Controller)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resources.Close(); _ = access.Controller.Close(); _ = proxy.Close() })

	granted := []permission.Permission{permission.RolesRead, permission.RolesWrite, permission.UsersManage, permission.TrafficAccessWrite, permission.ResourceWrite}
	role, err := s.SaveRole(t.Context(), identitytest.Principal(admin), identity.Role{Name: "policy operator", Permissions: granted})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssignRoles(t.Context(), identitytest.Principal(admin), operator.ID, 0, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	actor := identity.Principal{UserID: operator.ID, Permissions: granted}
	group, err := s.SaveGroup(t.Context(), actor, "", identity.GroupRequest{Name: "allowed"})
	if err != nil {
		t.Fatal("authorized group write failed", err)
	}
	// Reducing one's own role is a legitimate write and must commit.
	role.Permissions = []permission.Permission{permission.RolesRead}
	if _, err := s.SaveRole(t.Context(), actor, role); err != nil {
		t.Fatal("self demotion failed", err)
	}
	for name, write := range map[string]func() error{
		"save group": func() error {
			_, err := s.SaveGroup(t.Context(), actor, "", identity.GroupRequest{Name: "denied"})
			return err
		},
		"delete group": func() error { return s.DeleteGroup(t.Context(), actor, group.ID, group.Revision) },
		"access policy": func() error {
			_, err := access.Save(t.Context(), actor, access.Controller.Config())
			return err
		},
		"resource policy": func() error {
			_, err := resources.Save(t.Context(), actor, resource.CloneConfig(resources.Control.ResourceConfig()))
			return err
		},
	} {
		if err := write(); !errors.Is(err, management.ErrForbidden) {
			t.Errorf("%s with stale permissions = %v", name, err)
		}
	}
}

func TestProviderRevisionIsNotReusedAfterDeletion(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	id := "oidc-" + uuid.New().String()
	provider := oidclogin.Provider{Provider: id, Name: "enterprise", Issuer: "https://idp.example", ClientID: "client", ClientSecret: "proof", RedirectURL: "https://controller.example/api/v2/auth/oauth/" + id + "/callback"}
	if err := oidclogin.New(s).SaveProvider(t.Context(), admin.ID, provider); err != nil {
		t.Fatal(err)
	}
	saved, err := oidclogin.New(s).Provider(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if err := oidclogin.New(s).DeleteProvider(t.Context(), admin.ID, id); err != nil {
		t.Fatal(err)
	}
	if err := oidclogin.New(s).SaveProvider(t.Context(), admin.ID, provider); err != nil {
		t.Fatal(err)
	}
	recreated, err := oidclogin.New(s).Provider(t.Context(), id)
	if err != nil || recreated.Revision <= saved.Revision {
		t.Fatalf("provider revision reused: old=%d recreated=%d err=%v", saved.Revision, recreated.Revision, err)
	}
}
