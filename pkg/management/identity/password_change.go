package identity

import (
	"context"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

// StartPasswordChange keeps the current password usable until enrollment commits
// its replacement. Abandoning this short-lived capability cannot remove the last
// administrator's local recovery path. Completing it revokes prior credentials.
func (s *Store) StartPasswordChange(ctx context.Context, actor Principal) (IssuedCredential, error) {
	if actor.CredentialType != "session" || !actor.Allows(permission.IdentityRead) {
		return IssuedCredential{}, management.ErrForbidden
	}
	tx, err := s.DB.Write().BeginTx(ctx, nil)
	if err != nil {
		return IssuedCredential{}, err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err = FreshActor(ctx, tx, actor)
	if err != nil || !actor.Allows(permission.IdentityRead) {
		return IssuedCredential{}, management.ErrForbidden
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_credentials SET revoked=1 WHERE user_id=? AND kind='enrollment'`, actor.UserID); err != nil {
		return IssuedCredential{}, err
	}
	issued, err := IssueCredential(ctx, tx, actor.UserID, "enrollment", nil, time.Now().Add(15*time.Minute).Unix())
	if err != nil {
		return IssuedCredential{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_credentials SET enrollment_salt=? WHERE id=?`, clientSalt(), issued.ID); err != nil {
		return IssuedCredential{}, err
	}
	if err := audit.Record(ctx, tx, "user.password_change_started", actor.UserID, actor.UserID); err != nil {
		return IssuedCredential{}, err
	}
	return issued, tx.Commit()
}
