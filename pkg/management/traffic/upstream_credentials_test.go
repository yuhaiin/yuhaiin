package traffic

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/management/identitytest"
	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/security/credential"
)

func TestUpstreamSecretsAreIndependentAndRedacted(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	u := &UpstreamCredentials{store: s}
	var changed []string
	u.Changed = func(id string) { changed = append(changed, id) }
	request := UpstreamCredentialRequest{Name: "office", Type: credential.UsernamePassword, Username: "upstream-user", Password: "private-upstream-secret"}
	m, err := u.Save(t.Context(), identitytest.Principal(admin), "", request)
	if err != nil {
		t.Fatal(err)
	}
	value, revision, err := u.Lookup(t.Context(), m.ID)
	if err != nil || value != request.Value || revision != 1 {
		t.Fatalf("lookup: %+v %d %v", value, revision, err)
	}
	list, err := u.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(list)
	if strings.Contains(string(encoded), request.Password) || strings.Contains(string(encoded), request.Username) {
		t.Fatal("management list disclosed secret material")
	}
	request.Password = "rotated-secret"
	next, err := u.Save(t.Context(), identitytest.Principal(admin), m.ID, request)
	if err != nil || next.Revision != 2 {
		t.Fatalf("rotation: %+v %v", next, err)
	}
	if len(changed) != 2 || changed[0] != m.ID || changed[1] != m.ID {
		t.Fatal("cache invalidation missing")
	}
	reader := identitytest.User(t, s, "reader", identity.ReadOnly)
	if _, err := u.Save(t.Context(), identitytest.Principal(reader), "", request); err == nil {
		t.Fatal("reader stored an upstream secret")
	}
	if err := u.Delete(t.Context(), identitytest.Principal(admin), m.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.Lookup(t.Context(), m.ID); err == nil {
		t.Fatal("deleted secret resolved")
	}
}

func TestProxyCredentialSelfServiceCannotManageOtherOwners(t *testing.T) {
	s := identitytest.Store(t)
	a := identitytest.User(t, s, "alice", identity.NoManagement)
	b := identitytest.User(t, s, "bob", identity.NoManagement)
	p, err := NewProxyCredentials(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	own, err := p.Issue(t.Context(), identitytest.Principal(a), ProxyCredentialRequest{Name: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	if own.UserID != a.ID {
		t.Fatal("wrong owner")
	}
	if _, err := p.Issue(t.Context(), identitytest.Principal(a), ProxyCredentialRequest{Owner: b.ID, Name: "other"}); err == nil {
		t.Fatal("issued credential for another owner")
	}
	if err := p.Revoke(t.Context(), identitytest.Principal(b), own.ID); err == nil {
		t.Fatal("revoked another owner's credential")
	}
	if _, err := p.Rotate(t.Context(), identitytest.Principal(b), own.ID); err == nil {
		t.Fatal("rotated another owner's credential")
	}
	if !identitytest.Principal(a).Allows(permission.IdentityRead) || identitytest.Principal(a).Allows(permission.NodesRead) || identitytest.Principal(a).Allows(permission.TokensOwn) {
		t.Fatal("proxy user has management access")
	}
}

// Holding every SQLite connection proves new outbound credential resolution
// uses the immutable snapshot, rather than timing an accidentally fast query.
func TestUpstreamLookupNoSQLAndRotationInvalidation(t *testing.T) {
	s := identitytest.Store(t)
	admin := identitytest.User(t, s, "admin", identity.Admin)
	u := &UpstreamCredentials{store: s}
	request := UpstreamCredentialRequest{Name: "vpn", Type: credential.Password, Password: "old-secret"}
	m, err := u.Save(t.Context(), identitytest.Principal(admin), "", request)
	if err != nil {
		t.Fatal(err)
	}
	release := reserveDatabase(t, s.DB)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for range 1000 {
		value, rev, err := u.Lookup(ctx, m.ID)
		if err != nil || value.Password != "old-secret" || rev != 1 {
			t.Fatal("lookup accessed SQL or lost snapshot", rev, err)
		}
	}
	release()
	request.Password = "new-secret"
	u.Changed = func(id string) {
		value, revision, err := u.Lookup(t.Context(), id)
		if err != nil || value.Password != "new-secret" || revision != 2 {
			t.Fatal("notification preceded snapshot publication", revision, err)
		}
	}
	if _, err := u.Save(t.Context(), identitytest.Principal(admin), m.ID, request); err != nil {
		t.Fatal(err)
	}
	u.Close()
	if _, _, err := u.Lookup(t.Context(), m.ID); err == nil {
		t.Fatal("closed runtime retained accessible secret")
	}
	if u.cache.Load() != nil {
		t.Fatal("closed runtime retained secret snapshot")
	}
}

// reserveDatabase occupies every write and read connection until the returned
// function runs, so any database access on the tested path blocks.
func reserveDatabase(t *testing.T, db *sqldb.DB) (release func()) {
	t.Helper()
	if db.Read() == db.Write() {
		t.Fatal("expected separate read and write pools")
	}
	var conns []*sql.Conn
	release = func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}
	for _, pool := range []*sql.DB{db.Write(), db.Read()} {
		pool.SetMaxOpenConns(1)
		conn, err := pool.Conn(t.Context())
		if err != nil {
			release()
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	return release
}
