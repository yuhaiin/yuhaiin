package auth

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/identitytest"
	"github.com/Asutorufa/yuhaiin/pkg/management/webcryptotest"
)

func TestBrowserReferenceNeverTransmitsPassword(t *testing.T) {
	s := identitytest.Store(t)
	_, capability, err := s.CreateUser(t.Context(), "local", "admin", identity.Admin, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err := identity.NewPasswordService(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: s, Passwords: p}
	mux := http.NewServeMux()
	server.Register(mux)
	gate := server.Wrap(mux)
	const password = "private raw password never sent"
	var leaked atomic.Bool
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if bytes.Contains(body, []byte(password)) || strings.Contains(r.URL.String(), capability.Secret) {
			leaked.Store(true)
		}
		gate.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	c := webcryptotest.NewClient(t)
	var enrolled bool
	c.Call(t, map[string]any{"operation": "enroll", "origin": httpServer.URL, "capability": capability.Secret, "password": password}, &enrolled)
	if !enrolled {
		t.Fatal("browser enrollment failed")
	}
	var session identity.IssuedCredential
	c.Call(t, map[string]any{"operation": "login", "origin": httpServer.URL, "name": "admin", "password": password}, &session)
	if session.Secret == "" || leaked.Load() {
		t.Fatal("browser login failed or raw password leaked on wire")
	}
}
