package oidclogin

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/identitytest"
)

type oauthTransport func(*http.Request) (*http.Response, error)

func (f oauthTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOAuthBindingLifecycleAndConfiguration(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	u := identitytest.User(t, s, "reader", identity.ReadOnly)
	other := identitytest.User(t, s, "other", identity.ReadOnly)
	issued := identitytest.Session(t, s, u)
	actor, err := s.Authenticate(t.Context(), issued.Secret, "session")
	if err != nil {
		t.Fatal(err)
	}
	f := oauthFlow{Owner: u.ID, CredentialID: issued.ID}
	link := Link{Provider: "github", Subject: "42", DisplayName: "name"}
	if _, err := New(s).Complete(t.Context(), f, link, identitytest.Principal(other)); !errors.Is(err, management.ErrForbidden) {
		t.Fatal("cross-user link accepted")
	}
	if _, err := New(s).Complete(t.Context(), f, link, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := New(s).Complete(t.Context(), f, link, actor); !errors.Is(err, management.ErrConflict) {
		t.Fatal("duplicate binding accepted")
	}
	otherSession := identitytest.Session(t, s, other)
	otherActor, err := s.Authenticate(t.Context(), otherSession.Secret, "session")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(s).Complete(t.Context(), oauthFlow{Owner: other.ID, CredentialID: otherSession.ID}, link, otherActor); !errors.Is(err, management.ErrConflict) {
		t.Fatal("same identity bound to two users")
	}
	if _, err := s.ResetEnrollment(t.Context(), admin.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	links, err := New(s).Links(t.Context(), u.ID)
	if err != nil || len(links) != 0 {
		t.Fatal("reset retained OAuth bindings")
	}
	if _, err := New(s).Complete(t.Context(), f, Link{Provider: "google", Subject: "subject"}, actor); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatal("reset session completed binding")
	}
	config := Provider{Provider: "github", ClientID: "client", ClientSecret: "keep-secret", RedirectURL: "https://controller.example/api/v2/auth/oauth/github/callback"}
	if err := New(s).SaveProvider(t.Context(), admin.ID, config); err != nil {
		t.Fatal(err)
	}
	config.ClientSecret = ""
	config.ClientID = "updated"
	if err := New(s).SaveProvider(t.Context(), admin.ID, config); err != nil {
		t.Fatal(err)
	}
	stored, err := New(s).Provider(t.Context(), "github")
	if err != nil || stored.ClientSecret != "keep-secret" {
		t.Fatal("blank secret did not preserve existing")
	}
	public, err := New(s).Providers(t.Context())
	if err != nil || len(public) != 1 || public[0].ClientSecret != "" || !public[0].SecretConfigured {
		t.Fatal("settings leaked secret")
	}
	for _, callback := range []string{"http://public.example/api/v2/auth/oauth/github/callback", "https://controller.example/wrong", "https://controller.example/api/v2/auth/oauth/github/callback?x=1", "https://user:password@controller.example/api/v2/auth/oauth/github/callback"} {
		config.RedirectURL = callback
		if err := New(s).SaveProvider(t.Context(), admin.ID, config); !errors.Is(err, management.ErrInvalid) {
			t.Fatalf("unsafe callback %q accepted", callback)
		}
	}
}

func TestOAuthPendingGrantBoundsAndOrigin(t *testing.T) {
	o := New(nil)
	config := Provider{Provider: "github", ClientID: "client"}
	start, err := o.startLogin(config, "https://ui.example", identity.Principal{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Claim("google", start.State); err == nil {
		t.Fatal("provider mixup accepted")
	}
	o.mu.Lock()
	f := o.flows[start.State]
	f.Completion = "proof"
	o.flows[start.State] = f
	o.mu.Unlock()
	if _, err := o.Finish("github", start.State, start.Secret, "proof", "https://evil.example"); err == nil {
		t.Fatal("untrusted completion origin accepted")
	}
	o.Invalidate("github")
	if _, err := o.Claim("github", start.State); err == nil {
		t.Fatal("disabled provider retained pending flow")
	}
	for range 256 {
		if _, err := o.startLogin(config, "https://ui.example", identity.Principal{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.startLogin(config, "https://ui.example", identity.Principal{}); !errors.Is(err, management.ErrConflict) {
		t.Fatal("unbounded pending grants")
	}
	o.mu.Lock()
	for state, f := range o.flows {
		f.Expires = time.Now().Add(-time.Second)
		o.flows[state] = f
	}
	o.mu.Unlock()
	if _, err := o.startLogin(config, "https://ui.example", identity.Principal{}); err != nil {
		t.Fatal("expired grants not pruned")
	}
}

func TestSuspendingBuiltInProviderKeepsLinksAndDeletingRemovesThem(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	if _, err := s.DB.Write().ExecContext(t.Context(), `INSERT INTO management_oauth_links(provider,subject,user_id,display_name,created_at,issuer) VALUES('github','42',?,'name',1,'https://github.com')`, admin.ID); err != nil {
		t.Fatal(err)
	}
	config := Provider{Provider: "github", ClientID: "client", ClientSecret: "keep-secret", RedirectURL: "https://controller.example/api/v2/auth/oauth/github/callback"}
	if err := New(s).SaveProvider(t.Context(), admin.ID, config); err != nil {
		t.Fatal(err)
	}
	disabled := false
	config.ClientSecret, config.Enabled = "", &disabled
	if err := New(s).SaveProvider(t.Context(), admin.ID, config); err != nil {
		t.Fatal(err)
	}
	saved, err := New(s).Provider(t.Context(), "github")
	if err != nil || saved.Active() || saved.ClientSecret != "keep-secret" {
		t.Fatal("suspension did not keep the provider", saved.Active(), err)
	}
	if _, err := New(s).Start(t.Context(), saved, "https://controller.example", identity.Principal{}); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatal("suspended provider started a flow", err)
	}
	links, err := New(s).Links(t.Context(), admin.ID)
	if err != nil || len(links) != 1 {
		t.Fatal("suspension removed account links", links, err)
	}
	if err := New(s).DeleteProvider(t.Context(), admin.ID, "github"); err != nil {
		t.Fatal(err)
	}
	links, err = New(s).Links(t.Context(), admin.ID)
	if err != nil || len(links) != 0 {
		t.Fatal("deletion retained account links", links, err)
	}
	var event string
	if err := s.DB.Read().QueryRowContext(t.Context(), `SELECT event FROM management_security_events WHERE subject_id='github' ORDER BY id DESC LIMIT 1`).Scan(&event); err != nil || event != "oauth.provider_deleted" {
		t.Fatal("deletion audit event", event, err)
	}
}
