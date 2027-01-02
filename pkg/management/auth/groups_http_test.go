package auth

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/httpapi"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/identitytest"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/management/traffic"
)

func TestGroupHTTPPermissionsAndImmediateRevocation(t *testing.T) {
	runtime, err := OpenRuntime(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	admin := identitytest.User(t, runtime.store, "admin", identity.Admin)
	alice := identitytest.User(t, runtime.store, "alice", identity.NoManagement)
	manager, err := runtime.store.IssueToken(t.Context(), identitytest.Principal(admin), admin.ID, []permission.Permission{permission.UsersManage}, 0)
	if err != nil {
		t.Fatal(err)
	}
	user, err := runtime.store.IssueToken(t.Context(), identitytest.Principal(admin), alice.ID, []permission.Permission{permission.IdentityRead}, 0)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := runtime.Proxy.Issue(t.Context(), identitytest.Principal(alice), traffic.ProxyCredentialRequest{Name: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := runtime.Proxy.Verifier("entry", "http", []string{alice.ID})(t.Context(), alice.Login, []byte(credential.Secret))
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := runtime.Middleware(t.Context(), http.NewServeMux(), httpapi.MiddlewareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, secret string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
		path := "/api/v2/auth/groups"
		if method == "PUT" || method == "DELETE" {
			path += "/finance?revision=1"
		}
		if response := request(method, path, `{"name":"Finance","members":["`+alice.ID+`"]}`, user.Secret); response.Code != 403 {
			t.Fatalf("user escalated memberships via %s: %d", method, response.Code)
		}
	}
	response := request("POST", "/api/v2/auth/groups", `{"name":"Finance","members":["`+alice.ID+`"]}`, manager.Secret)
	if response.Code != 200 {
		t.Fatalf("create status=%d", response.Code)
	}
	if authenticated.Valid() {
		t.Fatal("successful response preceded traffic revocation")
	}
	var group identity.Group
	if err := json.Unmarshal(response.Body.Bytes(), &group); err != nil {
		t.Fatal(err)
	}
	if response := request("PUT", "/api/v2/auth/groups/"+group.ID, `{"name":"stale","revision":0}`, manager.Secret); response.Code != 409 {
		t.Fatalf("stale update=%d", response.Code)
	}
	if response := request("GET", "/api/v2/auth/groups/"+group.ID, "", manager.Secret); response.Code != 200 {
		t.Fatalf("inspect=%d", response.Code)
	}
}
