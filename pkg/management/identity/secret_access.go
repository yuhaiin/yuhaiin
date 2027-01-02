package identity

import (
	"context"
	"encoding/json/v2"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

// AuthorizeSecretRetrieval records that actor is about to read secrets of
// resource, after checking that it still may.
func (s *Store) AuthorizeSecretRetrieval(ctx context.Context, actor Principal, resource string) error {
	tx, err := s.DB.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err = FreshActor(ctx, tx, actor)
	if err != nil || !actor.Allows(permission.SecretsRead) {
		return management.ErrForbidden
	}
	if err := audit.Record(ctx, tx, "secret.retrieval_authorized", actor.UserID, resource); err != nil {
		return err
	}
	return tx.Commit()
}

// AuthorizeSensitiveChange records that actor is about to apply change, after
// checking that it still may. The private audit records authorization before writing another SQLite store.
// This is durable intent, never a claim that the separate configuration commit
// succeeded.
func (s *Store) AuthorizeSensitiveChange(ctx context.Context, actor Principal, change secret.Change) error {
	tx, err := s.DB.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err = FreshActor(ctx, tx, actor)
	if err != nil || change.Secrets && !actor.Allows(permission.SecretsManage) || change.Execute && !actor.Allows(permission.SystemExecute) || change.Security && !actor.Allows(permission.SecurityWrite) {
		return management.ErrForbidden
	}
	encoded, err := json.Marshal(change)
	if err != nil {
		return err
	}
	info := audit.InfoFrom(ctx)
	info.Changes = string(encoded)
	ctx = audit.WithInfo(ctx, info)
	if err := audit.Record(ctx, tx, "configuration.sensitive_change_authorized", actor.UserID, change.Resource); err != nil {
		return err
	}
	return tx.Commit()
}
