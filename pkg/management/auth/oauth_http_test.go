package auth

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/identitytest"
	"github.com/Asutorufa/yuhaiin/pkg/management/oauth"
	"github.com/Asutorufa/yuhaiin/pkg/management/oidclogin"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

func TestOAuthBrowserFlow(t *testing.T) {
	for _, provider := range []string{"github", "google"} {
		t.Run(provider, func(t *testing.T) {
			s := identitytest.Store(t)
			admin := identitytest.User(t, s, "admin", identity.Admin)
			reader := identitytest.User(t, s, "reader", identity.ReadOnly)
			browser := identitytest.Session(t, s, reader)
			p, err := s.Authenticate(t.Context(), browser.Secret, "session")
			if err != nil {
				t.Fatal(err)
			}
			config := oidclogin.Provider{Provider: provider, ClientID: "client", ClientSecret: "private-client-secret", RedirectURL: "https://controller.example/api/v2/auth/oauth/" + provider + "/callback"}
			if err := oidclogin.New(s).SaveProvider(t.Context(), admin.ID, config); err != nil {
				t.Fatal(err)
			}
			server := &Server{Store: s, AcceptOrigin: func(origin string, _ *http.Request) bool { return origin == "https://ui.example" }}
			mux := http.NewServeMux()
			server.Register(mux)
			gate := server.Wrap(mux)
			do := func(method, path, auth, origin, body string) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, "https://controller.example/api/v2/auth"+path, strings.NewReader(body))
				r.Header.Set("Authorization", auth)
				r.Header.Set("Origin", origin)
				r.Header.Set("User-Agent", "Test browser")
				r.Header.Set("X-Forwarded-For", "203.0.113.99")
				r.RemoteAddr = "192.0.2.1:1000"
				w := httptest.NewRecorder()
				gate.ServeHTTP(w, r)
				return w
			}
			var challenge string
			server.OAuth.HTTPClient = &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				body := `{"access_token":"provider-access-secret","token_type":"Bearer"}`
				if r.Method == http.MethodPost {
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					if oauth.S256Challenge(r.Form.Get("code_verifier")) != challenge || r.Form.Get("redirect_uri") != config.RedirectURL || r.Form.Get("client_secret") != config.ClientSecret || r.Form.Get("code") != "authorization-code" {
						t.Fatalf("incorrect token exchange: %v", r.Form)
					}
				} else {
					if r.Header.Get("Authorization") != "Bearer provider-access-secret" {
						t.Fatal("missing access token")
					}
					if provider == "github" {
						body = `{"id":123456789,"login":"renamable"}`
					} else {
						body = `{"sub":"google-stable-id","name":"Display Name"}`
					}
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			begin := func(link bool) oidclogin.Start {
				t.Helper()
				action := "start"
				auth := ""
				if link {
					action = "link"
					auth = "Session " + browser.Secret
				}
				w := do("POST", "/oauth/"+provider+"/"+action, auth, "https://ui.example", "{}")
				if w.Code != 200 {
					t.Fatalf("start: %d %s", w.Code, w.Body.String())
				}
				var out oidclogin.Start
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				u, err := url.Parse(out.AuthorizationURL)
				if err != nil {
					t.Fatal(err)
				}
				challenge = u.Query().Get("code_challenge")
				if challenge == "" || u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("state") != out.State {
					t.Fatal("missing PKCE/state")
				}
				return out
			}
			callback := func(start oidclogin.Start) string {
				t.Helper()
				w := do("GET", "/oauth/"+provider+"/callback?state="+start.State+"&code=authorization-code", "", "", "")
				if w.Code != 200 || !strings.Contains(w.Body.String(), "https://ui.example") || strings.Contains(w.Body.String(), "provider-access-secret") || strings.Contains(w.Body.String(), start.Secret) || w.Header().Get("Content-Security-Policy") == "" {
					t.Fatalf("unsafe callback: %d %s", w.Code, w.Body.String())
				}
				match := regexp.MustCompile(`completion:"([^"]+)"`).FindStringSubmatch(w.Body.String())
				if match == nil {
					t.Fatalf("missing completion proof: %s", w.Body.String())
				}
				proof := match[1]
				if w := do("GET", "/oauth/"+provider+"/callback?state="+start.State+"&code=authorization-code", "", "", ""); w.Code != 401 {
					t.Fatal("callback replay accepted")
				}
				return proof
			}
			finish := func(start oidclogin.Start, proof, auth string) *httptest.ResponseRecorder {
				body, _ := json.Marshal(map[string]string{"state": start.State, "secret": start.Secret, "completion": proof})
				return do("POST", "/oauth/"+provider+"/complete", auth, "https://ui.example", string(body))
			}
			start := begin(true)
			proof := callback(start)
			if w := finish(start, "wrong-proof", "Session "+browser.Secret); w.Code != 401 {
				t.Fatal("wrong completion proof accepted")
			}
			if w := finish(start, proof, "Session "+browser.Secret); w.Code != 200 {
				t.Fatalf("link: %d %s", w.Code, w.Body.String())
			}
			if w := finish(start, proof, "Session "+browser.Secret); w.Code != 401 {
				t.Fatal("completion replay accepted")
			}
			links, err := oidclogin.New(s).Links(t.Context(), reader.ID)
			if err != nil || len(links) != 1 {
				t.Fatalf("links=%v err=%v", links, err)
			}
			start = begin(false)
			proof = callback(start)
			w := finish(start, proof, "")
			if w.Code != 200 {
				t.Fatalf("login: %d %s", w.Code, w.Body.String())
			}
			var issued identity.IssuedCredential
			if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil {
				t.Fatal(err)
			}
			loggedIn, err := s.Authenticate(t.Context(), issued.Secret, "session")
			if err != nil || loggedIn.UserID != reader.ID || loggedIn.Allows(permission.UsersManage) || loggedIn.CredentialID != issued.ID {
				t.Fatalf("OAuth permission/identity mismatch: %+v %v", loggedIn, err)
			}
			sessions, err := s.Sessions(t.Context(), loggedIn)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, session := range sessions {
				if session.ID == issued.ID {
					found = true
					if !session.Current || session.AuthMethod != provider || session.UserAgent != "Test browser" || session.RemoteAddr != "192.0.2.1" || session.LastSeen == 0 {
						t.Fatalf("session metadata: %+v", session)
					}
				}
			}
			if !found {
				t.Fatal("OAuth session absent")
			}
			if err := oidclogin.New(s).Unlink(t.Context(), p, provider); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Authenticate(t.Context(), issued.Secret, "session"); !errors.Is(err, management.ErrUnauthorized) {
				t.Fatal("unlinked provider session survived")
			}
			start = begin(false)
			proof = callback(start)
			if w := finish(start, proof, ""); w.Code != 401 {
				t.Fatal("unbound OAuth created/logged in a local user")
			}
		})
	}
}

func TestOIDCProviderHTTPConfigurationAndPublicDiscovery(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	local := identitytest.Session(t, s, admin)
	var issuer *httptest.Server
	issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.MarshalWrite(w, map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"EdDSA"}})
	}))
	t.Cleanup(issuer.Close)
	server := &Server{Store: s, AcceptOrigin: func(origin string, _ *http.Request) bool { return origin == "https://ui.example" }}
	mux := http.NewServeMux()
	server.Register(mux)
	server.OAuth.HTTPClient = issuer.Client()
	gate := server.Wrap(mux)
	request := func(method, path string, body any, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, "https://controller.example/api/v2/auth"+path, strings.NewReader(string(encoded)))
		r.Header.Set("Origin", "https://ui.example")
		if authenticated {
			r.Header.Set("Authorization", "Session "+local.Secret)
		}
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		return w
	}
	config := oidclogin.Provider{Name: "Enterprise SSO", Issuer: issuer.URL, ClientID: "enterprise-client", ClientSecret: "private-client-secret", RedirectURL: "https://controller.example"}
	w := request("POST", "/oidc/settings", config, true)
	var saved oidclogin.Provider
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &saved) != nil || !saved.IsOIDC() || saved.Revision != 1 || saved.ClientSecret != "" || !saved.SecretConfigured || saved.RedirectURL != "https://controller.example/api/v2/auth/oauth/"+saved.Provider+"/callback" {
		t.Fatalf("provider creation failed: %d %s", w.Code, w.Body.String())
	}
	w = request("GET", "/oauth/providers?details=1", nil, false)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Enterprise SSO") || strings.Contains(w.Body.String(), "private-client-secret") {
		t.Fatal("unsafe public provider metadata", w.Code)
	}
	w = request("GET", "/oauth/settings/"+saved.Provider+"/status", nil, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ready":true`) {
		t.Fatal("discovery status unavailable", w.Code)
	}
	saved.Enabled = new(false)
	if w = request("PUT", "/oauth/settings/"+saved.Provider, saved, true); w.Code != 200 {
		t.Fatal("provider disable failed", w.Code)
	}
	if w = request("GET", "/oauth/providers", nil, false); w.Code != 200 || strings.Contains(w.Body.String(), saved.Provider) {
		t.Fatal("disabled provider advertised for login", w.Code)
	}
	if w = request("POST", "/oauth/"+saved.Provider+"/start", nil, false); w.Code == 200 {
		t.Fatal("disabled provider started login")
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
