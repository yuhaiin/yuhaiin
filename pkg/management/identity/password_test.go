package identity

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/webcryptotest"
)

func TestWebCryptoEncodingNormalizationAndSalt(t *testing.T) {
	c := webcryptotest.NewClient(t)
	p := parameters(clientSalt())
	for _, password := range []string{"correct horse battery staple", "密码-é-🦊", "密码-e\u0301-🦊", "  do not trim  "} {
		var got string
		c.Call(t, map[string]any{"operation": "derive", "password": password, "parameters": p}, &got)
		if got != webcryptotest.Derive(t, password, p.Salt, p.Iterations, p.Bytes) {
			t.Fatal("Web Crypto and Go PBKDF2 disagree")
		}
	}
	s := testStore(t)
	first, _, err := s.CreateUser(t.Context(), "local", "first", Admin, true)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.CreateUser(t.Context(), first.ID, "second", ReadOnly, false)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewPasswordService(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	firstParams, err := service.Parameters(t.Context(), "first")
	if err != nil {
		t.Fatal(err)
	}
	secondParams, err := service.Parameters(t.Context(), "second")
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := service.Parameters(t.Context(), "unknown")
	if err != nil {
		t.Fatal(err)
	}
	again, err := service.Parameters(t.Context(), "UNKNOWN")
	if err != nil {
		t.Fatal(err)
	}
	if firstParams.Salt == secondParams.Salt || unknown != again || len(unknown.Salt) != len(firstParams.Salt) {
		t.Fatal("salt uniqueness/unknown-account response failed")
	}
}

func TestEnrollmentLoginChangeAndSessionRevocation(t *testing.T) {
	s := testStore(t)
	u, enrollment, err := s.CreateUser(t.Context(), "local", "admin", Admin, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPasswordService(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	params, err := p.EnrollmentParameters(t.Context(), enrollment.Secret)
	if err != nil {
		t.Fatal(err)
	}
	credential := webcryptotest.Derive(t, "initial password", params.Salt, params.Iterations, params.Bytes)
	if err := p.Enroll(t.Context(), enrollment.Secret, credential); err != nil {
		t.Fatal(err)
	}
	if err := p.Enroll(t.Context(), enrollment.Secret, credential); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatalf("enrollment reused: %v", err)
	}
	var verifier, salt []byte
	if err := s.DB.Read().QueryRowContext(t.Context(), `SELECT credential,server_salt FROM management_users WHERE id=?`, u.ID).Scan(&verifier, &salt); err != nil {
		t.Fatal(err)
	}
	decoded, _ := base64.RawURLEncoding.DecodeString(credential)
	if bytes.Equal(verifier, decoded) || base64.RawURLEncoding.EncodeToString(salt) == params.Salt {
		t.Fatal("client credential or salt reused at rest")
	}
	for _, login := range []string{"admin", "missing"} {
		if _, err := p.Login(t.Context(), login, webcryptotest.Derive(t, "wrong password", params.Salt, params.Iterations, params.Bytes)); !errors.Is(err, management.ErrUnauthorized) {
			t.Fatalf("bad login %s: %v", login, err)
		}
	}
	session, err := p.Login(t.Context(), "ADMIN", credential)
	if err != nil {
		t.Fatal(err)
	}
	if session.ExpiresAt-session.CreatedAt != int64((8 * time.Hour).Seconds()) {
		t.Fatal("session expiry contract")
	}
	if _, err := s.Authenticate(t.Context(), session.Secret, "token"); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatal("session accepted as API token")
	}
	if _, err := s.Authenticate(t.Context(), session.Secret, "session"); err != nil {
		t.Fatal(err)
	}
	if err := s.Logout(t.Context(), session.Secret); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(t.Context(), session.Secret, "session"); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatal("logout did not revoke session")
	}
	reset, err := s.ResetEnrollment(t.Context(), u.ID, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := p.EnrollmentParameters(t.Context(), reset.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Salt == params.Salt {
		t.Fatal("password change reused client salt")
	}
	if err := p.Enroll(t.Context(), reset.Secret, webcryptotest.Derive(t, "changed password", changed.Salt, changed.Iterations, changed.Bytes)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Login(t.Context(), u.Login, credential); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatal("old credential survived change")
	}
	if _, err := p.Login(t.Context(), u.Login, webcryptotest.Derive(t, "changed password", changed.Salt, changed.Iterations, changed.Bytes)); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyServerKDFUpgradesOnLogin(t *testing.T) {
	s := testStore(t)
	u, enrollment, err := s.CreateUser(t.Context(), "local", "admin", Admin, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPasswordService(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	params, err := p.EnrollmentParameters(t.Context(), enrollment.Secret)
	if err != nil {
		t.Fatal(err)
	}
	credential := webcryptotest.Derive(t, "legacy password", params.Salt, params.Iterations, params.Bytes)
	if err := p.Enroll(t.Context(), enrollment.Secret, credential); err != nil {
		t.Fatal(err)
	}
	var kdf string
	if err := s.DB.Read().QueryRowContext(t.Context(), `SELECT password_kdf FROM management_users WHERE id=?`, u.ID).Scan(&kdf); err != nil || kdf != currentServerKDF {
		t.Fatalf("enrollment kdf = %q, %v", kdf, err)
	}
	// Rewrite the verifier as a pre-v2 database would have stored it.
	legacySalt := clientSalt()
	legacy, err := p.hash(t.Context(), credential, legacySalt, serverKDFv1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Write().ExecContext(t.Context(), `UPDATE management_users SET credential=?,server_salt=?,password_kdf=? WHERE id=?`, legacy, legacySalt, serverKDFv1, u.ID); err != nil {
		t.Fatal(err)
	}
	var generation int64
	if err := s.DB.Read().QueryRowContext(t.Context(), `SELECT generation FROM management_users WHERE id=?`, u.ID).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Login(t.Context(), "admin", webcryptotest.Derive(t, "wrong password", params.Salt, params.Iterations, params.Bytes)); !errors.Is(err, management.ErrUnauthorized) {
		t.Fatalf("wrong legacy login: %v", err)
	}
	if err := s.DB.Read().QueryRowContext(t.Context(), `SELECT password_kdf FROM management_users WHERE id=?`, u.ID).Scan(&kdf); err != nil || kdf != serverKDFv1 {
		t.Fatalf("failed login upgraded kdf: %q, %v", kdf, err)
	}
	if _, err := p.Login(t.Context(), "admin", credential); err != nil {
		t.Fatal(err)
	}
	var verifier, salt []byte
	var after int64
	if err := s.DB.Read().QueryRowContext(t.Context(), `SELECT credential,server_salt,password_kdf,generation FROM management_users WHERE id=?`, u.ID).Scan(&verifier, &salt, &kdf, &after); err != nil {
		t.Fatal(err)
	}
	if kdf != currentServerKDF || bytes.Equal(verifier, legacy) || bytes.Equal(salt, legacySalt) || after != generation {
		t.Fatalf("legacy verifier not upgraded in place: kdf=%q generation %d->%d", kdf, generation, after)
	}
	if _, err := p.Login(t.Context(), "admin", credential); err != nil {
		t.Fatalf("login after upgrade: %v", err)
	}
}
