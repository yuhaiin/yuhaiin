package identity

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"

	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
	"github.com/Asutorufa/yuhaiin/pkg/management/oauth"
	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

// revokeExceedingGrants revokes the OAuth grants of owner whose scopes are no
// longer all held by the owner. It runs inside every transaction that changes a
// user's role, custom roles or status, so lost permissions cannot come back
// through an old grant, and its tokens are invalid immediately.
func revokeExceedingGrants(ctx context.Context, tx *sql.Tx, owner string) error {
	var role string
	var disabled bool
	if err := tx.QueryRowContext(ctx, `SELECT role,disabled FROM management_users WHERE id=?`, owner).Scan(&role, &disabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,client_id,resource,scopes FROM management_oauth_grants WHERE user_id=? AND revoked=0`, owner)
	if err != nil {
		return err
	}
	type grant struct{ id, client, resource, scopes string }
	var grants []grant
	for rows.Next() {
		var g grant
		if err := rows.Scan(&g.id, &g.client, &g.resource, &g.scopes); err != nil {
			rows.Close()
			return err
		}
		grants = append(grants, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(grants) == 0 {
		return err
	}
	var effective []permission.Permission
	if !disabled {
		if effective, err = EffectivePermissions(ctx, tx, owner, role); err != nil {
			return err
		}
	}
	for _, g := range grants {
		var scopes []permission.Permission
		if err := json.Unmarshal([]byte(g.scopes), &scopes); err != nil {
			return err
		}
		if !disabled && oauth.Subset(scopes, effective) {
			continue
		}
		reason := "permissions_changed"
		if disabled {
			reason = "user_disabled"
		}
		if err := RevokeGrant(ctx, tx, g.id, reason); err != nil {
			return err
		}
		if err := audit.RecordOAuth(ctx, tx, "oauth.grant.revoked", "", g.id, audit.OAuthDetails{ClientID: g.client, Resource: g.resource, GrantID: g.id, Reason: reason}); err != nil {
			return err
		}
	}
	return nil
}

// roleHolders lists the users with an active OAuth grant that hold a custom role.
func roleHolders(ctx context.Context, tx *sql.Tx, role string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT g.user_id FROM management_oauth_grants g JOIN management_user_roles r ON r.user_id=g.user_id WHERE r.role_id=? AND g.revoked=0`, role)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		users = append(users, id)
	}
	return users, rows.Err()
}

// revokeExceedingGrantsForRole applies revokeExceedingGrants to every user
// assigned a custom role.
func revokeExceedingGrantsForRole(ctx context.Context, tx *sql.Tx, role string) error {
	users, err := roleHolders(ctx, tx, role)
	if err != nil {
		return err
	}
	for _, id := range users {
		if err := revokeExceedingGrants(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

func RevokeGrant(ctx context.Context, tx *sql.Tx, id, reason string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE management_oauth_grants SET revoked=1,revoked_reason=CASE WHEN revoked=0 THEN ? ELSE revoked_reason END WHERE id=?`, reason, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE management_credentials SET revoked=1 WHERE grant_id=?`, id)
	return err
}

// Credential kinds of the Authorization Server. OAuth access tokens present
// themselves as CredentialOAuth and are stored as KindOAuthAccess.
const (
	CredentialOAuth  = "oauth"
	KindOAuthAccess  = "oauth_access"
	KindOAuthRefresh = "oauth_refresh"
)
