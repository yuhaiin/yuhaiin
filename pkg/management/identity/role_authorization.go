package identity

import (
	"context"
	"database/sql"
	"slices"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

// Recheck sensitive role grants inside their write transaction. An in-flight
// request cannot keep permission that its owner lost after HTTP authentication.
// The request's original scopes remain an upper bound, including scoped tokens.
func FreshActor(ctx context.Context, tx *sql.Tx, actor Principal) (Principal, error) {
	var base string
	if err := tx.QueryRowContext(ctx, `SELECT role FROM management_users WHERE id=? AND disabled=0 AND credential IS NOT NULL`, actor.UserID).Scan(&base); err != nil {
		return Principal{}, management.ErrForbidden
	}
	current, err := EffectivePermissions(ctx, tx, actor.UserID, base)
	if err != nil {
		return Principal{}, err
	}
	if actor.CredentialID != "" {
		var encoded string
		kind := actor.CredentialType
		if kind == CredentialOAuth {
			kind = KindOAuthAccess
		}
		err := tx.QueryRowContext(ctx, `SELECT c.scopes FROM management_credentials c JOIN management_users u ON u.id=c.user_id LEFT JOIN management_oauth_grants g ON g.id=c.grant_id
			WHERE c.id=? AND c.user_id=? AND c.kind=? AND c.revoked=0 AND c.generation=u.generation AND (c.expires_at=0 OR c.expires_at>unixepoch())
			AND (c.grant_id IS NULL OR (g.revoked=0 AND g.expires_at>unixepoch()))`, actor.CredentialID, actor.UserID, kind).Scan(&encoded)
		if err != nil {
			return Principal{}, management.ErrForbidden
		}
	}
	actor.Permissions = slices.DeleteFunc(slices.Clone(actor.Permissions), func(p permission.Permission) bool { return !slices.Contains(current, p) })
	return actor, nil
}

// Store calls from the authenticated HTTP surface cannot administer a stronger
// account by assigning a built-in role, replacing its enrollment or deleting it.
// Local recovery calls intentionally have no HTTP Principal and retain their
// separately authorized recovery capability.
func authorizeUserMutation(ctx context.Context, tx *sql.Tx, owner, nextBase string) error {
	actor, authenticated := FromContext(ctx)
	if !authenticated {
		return nil
	}
	actor, err := FreshActor(ctx, tx, actor)
	if err != nil {
		return err
	}
	if !actor.Allows(permission.UsersManage) || nextBase != "" && !canGrant(actor, RolePermissions(nextBase)) {
		return management.ErrForbidden
	}
	if owner != "" {
		var base string
		if err := tx.QueryRowContext(ctx, `SELECT role FROM management_users WHERE id=?`, owner).Scan(&base); err != nil {
			return err
		}
		permissions, err := EffectivePermissions(ctx, tx, owner, base)
		if err != nil {
			return err
		}
		if !canGrant(actor, permissions) {
			return management.ErrForbidden
		}
	}
	return nil
}
