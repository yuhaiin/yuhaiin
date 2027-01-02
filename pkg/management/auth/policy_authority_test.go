package auth

import (
	"errors"
	"testing"
	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/contract/resource"
)

// Policy writes check the actor's current authority inside their own
// transaction, so permissions captured before a demotion cannot be used.
func TestPolicyWritesRecheckCurrentAuthority(t *testing.T) {
	s := testStore(t)
	admin := testUser(t, s, "admin", Admin)
	operator := testUser(t, s, "operator", NoManagement)
	proxy, err := NewProxyCredentials(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	access, err := NewAccessPolicies(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	resources, err := NewResourcePolicies(t.Context(), s, proxy, access.Controller)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resources.Close(); _ = access.Controller.Close(); _ = proxy.Close() })

	granted := []Permission{RolesRead, RolesWrite, UsersManage, TrafficAccessWrite, ResourceWrite}
	role, err := s.SaveRole(t.Context(), principal(admin), Role{Name: "policy operator", Permissions: granted})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssignRoles(t.Context(), principal(admin), operator.ID, 0, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	actor := Principal{UserID: operator.ID, Permissions: granted}
	group, err := s.SaveGroup(t.Context(), actor, "", GroupRequest{Name: "allowed"})
	if err != nil {
		t.Fatal("authorized group write failed", err)
	}
	// Reducing one's own role is a legitimate write and must commit.
	role.Permissions = []Permission{RolesRead}
	if _, err := s.SaveRole(t.Context(), actor, role); err != nil {
		t.Fatal("self demotion failed", err)
	}
	for name, write := range map[string]func() error{
		"save group":   func() error { _, err := s.SaveGroup(t.Context(), actor, "", GroupRequest{Name: "denied"}); return err },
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
		if err := write(); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s with stale permissions = %v", name, err)
		}
	}
}

func TestProviderRevisionIsNotReusedAfterDeletion(t *testing.T) {
	s := testStore(t)
	admin := testUser(t, s, "admin", Admin)
	id := "oidc-" + uuid.New().String()
	provider := OAuthProvider{Provider: id, Name: "enterprise", Issuer: "https://idp.example", ClientID: "client", ClientSecret: "proof", RedirectURL: "https://controller.example/api/v2/auth/oauth/" + id + "/callback"}
	if err := s.SaveOAuthProvider(t.Context(), admin.ID, provider); err != nil {
		t.Fatal(err)
	}
	saved, err := s.oauthProvider(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOAuthProvider(t.Context(), admin.ID, id); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveOAuthProvider(t.Context(), admin.ID, provider); err != nil {
		t.Fatal(err)
	}
	recreated, err := s.oauthProvider(t.Context(), id)
	if err != nil || recreated.Revision <= saved.Revision {
		t.Fatalf("provider revision reused: old=%d recreated=%d err=%v", saved.Revision, recreated.Revision, err)
	}
}
