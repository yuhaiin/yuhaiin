package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"github.com/Asutorufa/yuhaiin/pkg/storage/sqldb"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"
)

var (
	ErrInvalid      = errors.New("invalid management request")
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrConflict     = errors.New("management identity conflict")
)

type User struct {
	ID        string `json:"id"`
	Login     string `json:"login"`
	Role      string `json:"role"`
	Disabled  bool   `json:"disabled"`
	Enrolled  bool   `json:"enrolled"`
	CreatedAt int64  `json:"createdAt"`
	UpdatedAt int64  `json:"updatedAt"`
}

type Credential struct {
	ID        string       `json:"id"`
	UserID    string       `json:"userId"`
	Kind      string       `json:"kind"`
	Prefix    string       `json:"prefix"`
	Scopes    []Permission `json:"scopes"`
	CreatedAt int64        `json:"createdAt"`
	ExpiresAt int64        `json:"expiresAt"`
	Revoked   bool         `json:"revoked"`
	Name      string       `json:"name"`
	Note      string       `json:"note"`
}

// TokenLabels are operator-facing metadata for API tokens. They are never used
// for authentication or authorization decisions.
type TokenLabels struct {
	Name string `json:"name"`
	Note string `json:"note"`
}

const (
	maxTokenNameLength = 64
	maxTokenNoteLength = 512
)

// normalize trims surrounding whitespace and rejects oversized or control
// characters. Notes may contain line breaks; names are single-line.
func (l TokenLabels) normalize() (TokenLabels, error) {
	l.Name, l.Note = strings.TrimSpace(l.Name), strings.TrimSpace(l.Note)
	if !utf8.ValidString(l.Name) || !utf8.ValidString(l.Note) ||
		utf8.RuneCountInString(l.Name) > maxTokenNameLength || utf8.RuneCountInString(l.Note) > maxTokenNoteLength {
		return TokenLabels{}, ErrInvalid
	}
	for _, r := range l.Name {
		if unicode.IsControl(r) {
			return TokenLabels{}, ErrInvalid
		}
	}
	for _, r := range l.Note {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return TokenLabels{}, ErrInvalid
		}
	}
	return l, nil
}

func setTokenLabels(ctx context.Context, tx *sql.Tx, issued *IssuedCredential, labels TokenLabels) error {
	if labels == (TokenLabels{}) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_credentials SET name=?,note=? WHERE id=? AND kind='token'`, labels.Name, labels.Note, issued.ID); err != nil {
		return err
	}
	issued.Name, issued.Note = labels.Name, labels.Note
	return nil
}

type IssuedCredential struct {
	Credential
	Secret string `json:"secret"`
}

type SecurityEvent struct {
	ID             int64  `json:"id"`
	OccurredAt     int64  `json:"occurredAt"`
	Event          string `json:"event"`
	ActorID        string `json:"actorId"`
	SubjectID      string `json:"subjectId"`
	Source         string `json:"source"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	CredentialID   string `json:"credentialId"`
	Result         string `json:"result"`
	Changes        string `json:"changes"`
	AuthMethod     string `json:"authMethod"`
	PolicyRevision string `json:"policyRevision"`
	Reason         string `json:"reason"`
}

type Store struct {
	db             *sqldb.DB
	auditFailures  atomic.Uint64
	auditForwarder atomic.Pointer[AuditForwarder]
}

func NewStore(db *sqldb.DB) *Store { return &Store{db: db} }

const userColumns = `id, login, role, disabled, credential IS NOT NULL, created_at, updated_at`

type scanner interface{ Scan(...any) error }

func scanUser(row scanner) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Login, &u.Role, &u.Disabled, &u.Enrolled, &u.CreatedAt, &u.UpdatedAt)
	return u, err
}

func (s *Store) User(ctx context.Context, id string) (User, error) {
	return scanUser(s.db.Read().QueryRowContext(ctx, `SELECT `+userColumns+` FROM management_users WHERE id=?`, id))
}

func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.db.Read().QueryContext(ctx, `SELECT `+userColumns+` FROM management_users ORDER BY login`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func validUser(login, role string) bool {
	if len(login) < 1 || len(login) > 64 || (role != NoManagement && len(RolePermissions(role)) == 0) {
		return false
	}
	for _, c := range login {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}

// CreateUser never accepts a password. Enrollment is a separate, single-use
// capability exchange; pending users cannot authenticate or protect a last admin.
func (s *Store) CreateUser(ctx context.Context, actor, login, role string, bootstrap bool) (User, IssuedCredential, error) {
	if !validUser(login, role) || bootstrap && role != Admin {
		return User{}, IssuedCredential{}, ErrInvalid
	}
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return User{}, IssuedCredential{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := authorizeUserMutation(ctx, tx, "", role); err != nil {
		return User{}, IssuedCredential{}, err
	}

	if bootstrap {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM management_users`).Scan(&count); err != nil {
			return User{}, IssuedCredential{}, err
		}
		if count != 0 {
			return User{}, IssuedCredential{}, ErrConflict
		}
	}
	now := time.Now().Unix()
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM management_users`).Scan(&total); err != nil {
		return User{}, IssuedCredential{}, err
	}
	if total >= 1024 {
		return User{}, IssuedCredential{}, ErrConflict
	}
	u := User{ID: uuid.New().String(), Login: login, Role: role, CreatedAt: now, UpdatedAt: now}
	if _, err := tx.ExecContext(ctx, `INSERT INTO management_users(id,login,role,client_salt,created_at,updated_at) VALUES(?,?,?,?,?,?)`, u.ID, u.Login, u.Role, clientSalt(), now, now); err != nil {
		return User{}, IssuedCredential{}, ErrConflict
	}
	issued, err := issueCredential(ctx, tx, u.ID, "enrollment", nil, now+900)
	if err != nil {
		return User{}, IssuedCredential{}, err
	}
	if err := recordEvent(ctx, tx, "user.created", actor, u.ID); err != nil {
		return User{}, IssuedCredential{}, err
	}
	return u, issued, tx.Commit()
}

func (s *Store) UpdateUser(ctx context.Context, actor, id, login, role string, disabled bool) error {
	if !validUser(login, role) {
		return ErrInvalid
	}
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := authorizeUserMutation(ctx, tx, id, role); err != nil {
		return err
	}

	// Increment on disable so re-enabling cannot resurrect credentials.
	var before struct {
		Login    string `json:"login"`
		Role     string `json:"role"`
		Disabled bool   `json:"disabled"`
	}
	if err := tx.QueryRowContext(ctx, `SELECT login,role,disabled FROM management_users WHERE id=?`, id).Scan(&before.Login, &before.Role, &before.Disabled); err != nil {
		return err
	}
	after := before
	after.Login, after.Role, after.Disabled = login, role, disabled
	changes, err := json.Marshal(struct {
		Before any `json:"before"`
		After  any `json:"after"`
	}{before, after})
	if err != nil {
		return err
	}
	info, _ := ctx.Value(auditKey{}).(auditInfo)
	info.changes = string(changes)
	ctx = context.WithValue(ctx, auditKey{}, info)
	result, err := tx.ExecContext(ctx, `UPDATE management_users SET login=?,role=?,disabled=?,
		generation=generation+CASE WHEN disabled=0 AND ?=1 THEN 1 ELSE 0 END,updated_at=? WHERE id=?`, login, role, disabled, disabled, time.Now().Unix(), id)
	if err != nil {
		return ErrConflict
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return sql.ErrNoRows
	}
	// A role change or disable revokes OAuth grants the user can no longer back.
	if err := revokeExceedingGrants(ctx, tx, id); err != nil {
		return err
	}
	if err := recordEvent(ctx, tx, "user.updated", actor, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteUser(ctx context.Context, actor, id string) error {
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := authorizeUserMutation(ctx, tx, id, ""); err != nil {
		return err
	}

	result, err := tx.ExecContext(ctx, `DELETE FROM management_users WHERE id=?`, id)
	if err != nil {
		return ErrConflict
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return sql.ErrNoRows
	}
	if err := recordEvent(ctx, tx, "user.deleted", actor, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetEnrollment is available to administrators and intentional local recovery.
// It invalidates sessions, tokens, and any previous enrollment in one transaction.
func (s *Store) ResetEnrollment(ctx context.Context, actor, id string) (IssuedCredential, error) {
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return IssuedCredential{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := authorizeUserMutation(ctx, tx, id, ""); err != nil {
		return IssuedCredential{}, err
	}

	if _, authenticated := FromContext(ctx); authenticated {
		var last int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM management_users WHERE id=? AND role='admin' AND disabled=0 AND credential IS NOT NULL AND NOT EXISTS(SELECT 1 FROM management_users WHERE id!=? AND role='admin' AND disabled=0 AND credential IS NOT NULL)`, id, id).Scan(&last); err != nil {
			return IssuedCredential{}, err
		}
		if last != 0 {
			return IssuedCredential{}, ErrConflict
		}
	}

	result, err := tx.ExecContext(ctx, `UPDATE management_users SET credential=NULL, server_salt=NULL, client_salt=?, generation=generation+1, updated_at=? WHERE id=?`, clientSalt(), time.Now().Unix(), id)
	if err != nil {
		return IssuedCredential{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return IssuedCredential{}, sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_credentials SET revoked=1 WHERE user_id=?`, id); err != nil {
		return IssuedCredential{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_oauth_grants SET revoked=1,revoked_reason='credentials_reset' WHERE user_id=? AND revoked=0`, id); err != nil {
		return IssuedCredential{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM management_oauth_links WHERE user_id=?`, id); err != nil {
		return IssuedCredential{}, err
	}
	// A credential reset is account recovery: revoke every Passkey too.
	if _, err := tx.ExecContext(ctx, `DELETE FROM management_passkeys WHERE user_id=?`, id); err != nil {
		return IssuedCredential{}, err
	}
	issued, err := issueCredential(ctx, tx, id, "enrollment", nil, time.Now().Add(15*time.Minute).Unix())
	if err != nil {
		return IssuedCredential{}, err
	}
	if err := recordEvent(ctx, tx, "user.credentials_reset", actor, id); err != nil {
		return IssuedCredential{}, err
	}
	return issued, tx.Commit()
}

func issueCredential(ctx context.Context, tx *sql.Tx, owner, kind string, scopes []Permission, expiry int64) (IssuedCredential, error) {
	var generation int64
	if err := tx.QueryRowContext(ctx, `SELECT generation FROM management_users WHERE id=? AND disabled=0`, owner).Scan(&generation); err != nil {
		return IssuedCredential{}, ErrInvalid
	}
	// Bound persisted credentials, including revoked records. Expired/revoked
	// records can be pruned without retaining a reusable authentication secret.
	// OAuth credentials have their own per-grant bounds and keep rotated
	// refresh tokens for reuse detection, so they are not pruned or counted here.
	if _, err := tx.ExecContext(ctx, `DELETE FROM management_credentials WHERE user_id=? AND kind IN ('token','session','enrollment') AND (revoked=1 OR (expires_at>0 AND expires_at<=?))`, owner, time.Now().Unix()); err != nil {
		return IssuedCredential{}, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM management_credentials WHERE user_id=? AND kind IN ('token','session','enrollment')`, owner).Scan(&count); err != nil {
		return IssuedCredential{}, err
	}
	if count >= 64 {
		return IssuedCredential{}, ErrConflict
	}
	var entropy [32]byte
	_, _ = rand.Read(entropy[:])
	secret := "yu_" + base64.RawURLEncoding.EncodeToString(entropy[:])
	verifier := sha256.Sum256([]byte(secret))
	encoded, err := json.Marshal(scopes)
	if err != nil {
		return IssuedCredential{}, err
	}
	c := Credential{ID: uuid.New().String(), UserID: owner, Kind: kind, Prefix: secret[:11], Scopes: slices.Clone(scopes), CreatedAt: time.Now().Unix(), ExpiresAt: expiry}
	_, err = tx.ExecContext(ctx, `INSERT INTO management_credentials(id,user_id,kind,verifier,prefix,scopes,generation,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`, c.ID, owner, kind, verifier[:], c.Prefix, string(encoded), generation, c.CreatedAt, expiry)
	if err == nil && kind == "session" {
		info, _ := ctx.Value(sessionInfoKey{}).(sessionInfo)
		err = saveSessionInfo(ctx, tx, c.ID, info)
	}
	return IssuedCredential{Credential: c, Secret: secret}, err
}

// IssueToken snapshots the owner's permissions, capped by the caller's scopes.
// Role promotion cannot silently broaden an already-issued token.
func (s *Store) IssueToken(ctx context.Context, actor Principal, owner string, scopes []Permission, expiry int64) (IssuedCredential, error) {
	return s.IssueLabeledToken(ctx, actor, owner, scopes, expiry, TokenLabels{})
}

// IssueLabeledToken is IssueToken with an operator-facing name and note.
func (s *Store) IssueLabeledToken(ctx context.Context, actor Principal, owner string, scopes []Permission, expiry int64, labels TokenLabels) (IssuedCredential, error) {
	labels, err := labels.normalize()
	if err != nil {
		return IssuedCredential{}, err
	}
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return IssuedCredential{}, err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err = freshRoleActor(ctx, tx, actor)
	if err != nil {
		return IssuedCredential{}, err
	}

	u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM management_users WHERE id=?`, owner))
	if err != nil || u.Disabled || !u.Enrolled {
		return IssuedCredential{}, ErrInvalid
	}
	if owner != actor.UserID && !actor.Allows(TokensManage) {
		return IssuedCredential{}, ErrForbidden
	}
	allowed, err := effectivePermissions(ctx, tx, owner, u.Role)
	if err != nil {
		return IssuedCredential{}, err
	}
	if len(scopes) == 0 {
		scopes = allowed
	}
	for _, scope := range scopes {
		if !slices.Contains(allowed, scope) || !actor.Allows(scope) {
			return IssuedCredential{}, ErrForbidden
		}
	}
	if expiry != 0 && expiry <= time.Now().Unix() {
		return IssuedCredential{}, ErrInvalid
	}
	issued, err := issueCredential(ctx, tx, owner, "token", scopes, expiry)
	if err != nil {
		return IssuedCredential{}, err
	}
	if err := setTokenLabels(ctx, tx, &issued, labels); err != nil {
		return IssuedCredential{}, err
	}
	if err := recordEvent(ctx, tx, "token.created", actor.UserID, issued.ID); err != nil {
		return IssuedCredential{}, err
	}
	return issued, tx.Commit()
}

func (s *Store) Authenticate(ctx context.Context, secret, kind string) (Principal, error) {
	if len(secret) != 46 || !strings.HasPrefix(secret, "yu_") {
		return Principal{}, ErrUnauthorized
	}
	tx, err := s.db.Read().BeginTx(ctx, nil)
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	defer func() { _ = tx.Rollback() }()
	verifier := sha256.Sum256([]byte(secret))
	var p Principal
	var role, encoded string
	var lastSeen int64
	err = tx.QueryRowContext(ctx, `SELECT u.id,u.role,c.scopes,c.id,c.last_seen,c.auth_method FROM management_credentials c JOIN management_users u ON u.id=c.user_id
		WHERE c.verifier=? AND c.kind=? AND c.revoked=0 AND u.disabled=0 AND u.credential IS NOT NULL
		AND c.generation=u.generation AND (c.expires_at=0 OR c.expires_at>?)`, verifier[:], kind, time.Now().Unix()).Scan(&p.UserID, &role, &encoded, &p.CredentialID, &lastSeen, &p.AuthMethod)
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	p.CredentialType = kind
	if kind == "token" {
		p.AuthMethod = "token"
	}
	allowed, err := effectivePermissions(ctx, tx, p.UserID, role)
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	if err := tx.Commit(); err != nil {
		return Principal{}, ErrUnauthorized
	}
	if kind == "session" {
		if now := time.Now().Unix(); lastSeen < now-60 {
			_, _ = s.db.Write().ExecContext(ctx, `UPDATE management_credentials SET last_seen=? WHERE id=? AND last_seen<?`, now, p.CredentialID, now-60)
		}
		p.Permissions = allowed
		return p, nil
	}
	var scopes []Permission
	if json.Unmarshal([]byte(encoded), &scopes) != nil {
		return Principal{}, ErrUnauthorized
	}
	for _, scope := range scopes {
		if slices.Contains(allowed, scope) {
			p.Permissions = append(p.Permissions, scope)
		}
	}
	return p, nil
}

func (s *Store) logout(ctx context.Context, secret string) error {
	verifier := sha256.Sum256([]byte(secret))
	_, err := s.db.Write().ExecContext(ctx, `UPDATE management_credentials SET revoked=1 WHERE verifier=? AND kind='session'`, verifier[:])
	return err
}

func (s *Store) Credentials(ctx context.Context, owner string) ([]Credential, error) {
	rows, err := s.db.Read().QueryContext(ctx, `SELECT id,user_id,kind,prefix,scopes,created_at,expires_at,revoked,name,note FROM management_credentials WHERE user_id=? AND kind='token' ORDER BY created_at,id`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Credential{}
	for rows.Next() {
		var c Credential
		var encoded string
		if err := rows.Scan(&c.ID, &c.UserID, &c.Kind, &c.Prefix, &encoded, &c.CreatedAt, &c.ExpiresAt, &c.Revoked, &c.Name, &c.Note); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(encoded), &c.Scopes); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) Revoke(ctx context.Context, actor Principal, id string) error {
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var owner string
	if err := tx.QueryRowContext(ctx, `SELECT user_id FROM management_credentials WHERE id=? AND kind='token'`, id).Scan(&owner); err != nil {
		return err
	}
	if owner != actor.UserID && !actor.Allows(TokensManage) {
		return ErrForbidden
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_credentials SET revoked=1 WHERE id=?`, id); err != nil {
		return err
	}
	if err := recordEvent(ctx, tx, "token.revoked", actor.UserID, id); err != nil {
		return err
	}
	return tx.Commit()
}

// RotateToken atomically revokes the old verifier and issues a new opaque
// secret with the same owner, expiry and scopes. Failed rotation preserves the
// previous token. Reset/disabled/expired credentials cannot be revived here.
func (s *Store) RotateToken(ctx context.Context, actor Principal, id string) (IssuedCredential, error) {
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return IssuedCredential{}, err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err = freshRoleActor(ctx, tx, actor)
	if err != nil {
		return IssuedCredential{}, err
	}

	var owner, role, encoded string
	var expiry int64
	var labels TokenLabels
	err = tx.QueryRowContext(ctx, `SELECT c.user_id,u.role,c.scopes,c.expires_at,c.name,c.note FROM management_credentials c JOIN management_users u ON u.id=c.user_id
		WHERE c.id=? AND c.kind='token' AND c.revoked=0 AND u.disabled=0 AND u.credential IS NOT NULL AND c.generation=u.generation AND (c.expires_at=0 OR c.expires_at>?)`, id, time.Now().Unix()).Scan(&owner, &role, &encoded, &expiry, &labels.Name, &labels.Note)
	if err != nil {
		return IssuedCredential{}, err
	}
	if owner != actor.UserID && !actor.Allows(TokensManage) {
		return IssuedCredential{}, ErrForbidden
	}
	var scopes []Permission
	if json.Unmarshal([]byte(encoded), &scopes) != nil {
		return IssuedCredential{}, ErrInvalid
	}
	allowed, err := effectivePermissions(ctx, tx, owner, role)
	if err != nil {
		return IssuedCredential{}, err
	}
	for _, scope := range scopes {
		if !actor.Allows(scope) || !slices.Contains(allowed, scope) {
			return IssuedCredential{}, ErrForbidden
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_credentials SET revoked=1 WHERE id=?`, id); err != nil {
		return IssuedCredential{}, err
	}
	issued, err := issueCredential(ctx, tx, owner, "token", scopes, expiry)
	if err != nil {
		return IssuedCredential{}, err
	}
	if err := setTokenLabels(ctx, tx, &issued, labels); err != nil {
		return IssuedCredential{}, err
	}
	if err := recordEvent(ctx, tx, "token.rotated", actor.UserID, issued.ID); err != nil {
		return IssuedCredential{}, err
	}
	return issued, tx.Commit()
}

// UpdateTokenLabels renames or re-annotates an active token. Labels carry no
// authority, so the same owner-or-tokens:manage rule as revocation applies.
func (s *Store) UpdateTokenLabels(ctx context.Context, actor Principal, id string, labels TokenLabels) (Credential, error) {
	labels, err := labels.normalize()
	if err != nil {
		return Credential{}, err
	}
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return Credential{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var c Credential
	var encoded string
	err = tx.QueryRowContext(ctx, `SELECT id,user_id,kind,prefix,scopes,created_at,expires_at,revoked FROM management_credentials WHERE id=? AND kind='token' AND revoked=0`, id).
		Scan(&c.ID, &c.UserID, &c.Kind, &c.Prefix, &encoded, &c.CreatedAt, &c.ExpiresAt, &c.Revoked)
	if err != nil {
		return Credential{}, err
	}
	if c.UserID != actor.UserID && !actor.Allows(TokensManage) {
		return Credential{}, ErrForbidden
	}
	if err := json.Unmarshal([]byte(encoded), &c.Scopes); err != nil {
		return Credential{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_credentials SET name=?,note=? WHERE id=?`, labels.Name, labels.Note, id); err != nil {
		return Credential{}, err
	}
	if err := recordEvent(ctx, tx, "token.updated", actor.UserID, id); err != nil {
		return Credential{}, err
	}
	c.Name, c.Note = labels.Name, labels.Note
	return c, tx.Commit()
}

// Events retains the legacy bounded array contract. New consumers use AuditPage.
func (s *Store) Events(ctx context.Context) ([]SecurityEvent, error) {
	rows, err := s.db.Read().QueryContext(ctx, `SELECT `+auditColumns+` FROM management_security_events ORDER BY id DESC LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecurityEvent{}
	for rows.Next() {
		e, err := scanAuditEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
