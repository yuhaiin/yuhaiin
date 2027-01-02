package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Every management RPC passes the whole-mux gate, so the Origin rules are
// tested there instead of on individual routes.
func originTestHandler(t *testing.T) (*AppInstance, http.Handler, *int) {
	t.Helper()
	calls := new(int)
	mux := http.NewServeMux()
	HandleFunc(mux, "POST /api/v2/rpc/settings.save", func(http.ResponseWriter, *http.Request) error {
		*calls++
		return nil
	})
	dir := t.TempDir()
	app := &AppInstance{StartOptions: &StartOptions{ConfigPath: dir}, Mux: mux, Setting: NewSettingsController(nil, dir, nil)}
	return app, app.localManagement(), calls
}

func TestManagementRPCOriginPolicy(t *testing.T) {
	app, handler, calls := originTestHandler(t)
	send := func(peer, origin string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:50051/api/v2/rpc/settings.save", nil)
		request.RemoteAddr = peer
		if origin != "" {
			request.Header.Set("Origin", origin)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, tc := range []struct {
		name, peer, origin string
		allow              bool
	}{
		{"local CLI", "127.0.0.1:1234", "", true},
		{"local browser", "127.0.0.1:1234", "http://localhost:50051", true},
		{"mapped loopback browser", "[::ffff:127.0.0.1]:1234", "http://localhost:50051", true},
		{"official static frontend", "127.0.0.1:1234", officialGatewayUIOrigin, true},
		{"official static frontend IPv6", "[::1]:1234", officialGatewayUIOrigin, true},
		{"remote client no origin", "192.0.2.10:1234", "", false},
		{"remote client trusted origin", "192.0.2.10:1234", officialGatewayUIOrigin, false},
		{"untrusted website", "127.0.0.1:1234", "https://attacker.example", false},
		{"untrusted github pages", "127.0.0.1:1234", "https://attacker.github.io", false},
		{"suffix confusion", "127.0.0.1:1234", "https://yuhaiin.github.io.attacker.example", false},
		{"host confusion", "127.0.0.1:1234", "https://yuhaiin.github.io@attacker.example", false},
		{"http official page", "127.0.0.1:1234", "http://yuhaiin.github.io", false},
		{"unexpected official port", "127.0.0.1:1234", "https://yuhaiin.github.io:444", false},
		{"opaque origin", "127.0.0.1:1234", "null", false},
		{"untrusted same-host DNS rebinding", "127.0.0.1:1234", "http://attacker.example", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*calls = 0
			response := send(tc.peer, tc.origin)
			if allowed := *calls == 1; allowed != tc.allow || (response.Code == http.StatusOK) != tc.allow {
				t.Fatalf("allowed=%v status=%d want=%v", allowed, response.Code, tc.allow)
			}
			want := ""
			if tc.allow {
				want = tc.origin
			}
			if got := response.Header().Get("Access-Control-Allow-Origin"); got != want {
				t.Fatalf("allow origin = %q, want %q", got, want)
			}
		})
	}

	t.Run("custom allowlist", func(t *testing.T) {
		origins := app.Setting.(*SettingsController).origins
		origins.set([]string{"https://trusted.example"})
		if code := send("127.0.0.1:1234", "https://trusted.example").Code; code != http.StatusOK {
			t.Fatal("trusted custom origin should work on loopback", code)
		}
		origins.set(nil)
		if code := send("127.0.0.1:1234", "https://trusted.example").Code; code != http.StatusForbidden {
			t.Fatal("removed custom origin should immediately stop working", code)
		}
	})
}

func TestManagementOriginPreflight(t *testing.T) {
	_, handler, calls := originTestHandler(t)
	for _, tc := range []struct {
		origin, peer string
		status       int
	}{
		{officialGatewayUIOrigin, "127.0.0.1:1234", http.StatusNoContent},
		{"https://attacker.example", "127.0.0.1:1234", http.StatusForbidden},
		{officialGatewayUIOrigin, "192.0.2.2:1234", http.StatusForbidden},
	} {
		request := httptest.NewRequest(http.MethodOptions, "/api/v2/rpc/settings.save", nil)
		request.RemoteAddr = tc.peer
		request.Header.Set("Origin", tc.origin)
		request.Header.Set("Access-Control-Request-Method", "POST")
		request.Header.Set("Access-Control-Request-Headers", "content-type")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != tc.status || *calls != 0 {
			t.Fatalf("origin=%q peer=%q code=%d calls=%d want %d", tc.origin, tc.peer, response.Code, *calls, tc.status)
		}
	}
}

func TestTrustedOriginValidation(t *testing.T) {
	for _, tc := range []struct {
		origins []string
		valid   bool
	}{
		{nil, true},
		{[]string{"https://example.com", "https://user.example:8443"}, true},
		{[]string{"http://localhost:5173"}, true},
		{[]string{"http://127.0.0.1:5173"}, true},
		{[]string{"http://example.com"}, false},
		{[]string{"https://*.example.com"}, false},
		{[]string{"https://example.com/path"}, false},
		{[]string{"https://example.com/?q=1"}, false},
		{[]string{"null"}, false},
		{[]string{"https://example.com", "https://example.com"}, false},
	} {
		err := validateTrustedOrigins(tc.origins)
		if (err == nil) != tc.valid {
			t.Fatalf("origins=%q valid=%v err=%v", tc.origins, tc.valid, err)
		}
	}
}
