package identity

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

type Role struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	Permissions []permission.Permission `json:"permissions"`
	Revision    uint64                  `json:"revision"`
	BuiltIn     bool                    `json:"builtIn"`
}

type RoleAssignment struct {
	UserID      string                  `json:"userId"`
	BaseRole    string                  `json:"baseRole"`
	Disabled    bool                    `json:"disabled"`
	Enrolled    bool                    `json:"enrolled"`
	RoleIDs     []string                `json:"roleIds"`
	Revision    uint64                  `json:"revision"`
	Permissions []permission.Permission `json:"permissions"`
}

type roleQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// Effective permissions are resolved on management requests, never forwarding.
// Unknown durable permissions fail closed; tokens additionally intersect their
// immutable issuance scopes in Authenticate.
func EffectivePermissions(ctx context.Context, query roleQuery, owner, base string) ([]permission.Permission, error) {
	permissions := RolePermissions(base)
	if len(permissions) == 0 {
		return nil, management.ErrInvalid
	}
	rows, err := query.QueryContext(ctx, `SELECT r.permissions FROM management_roles r JOIN management_user_roles u ON u.role_id=r.id WHERE u.user_id=? ORDER BY r.id`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var encoded string
		if err := rows.Scan(&encoded); err != nil {
			return nil, err
		}
		var custom []permission.Permission
		if err := json.Unmarshal([]byte(encoded), &custom); err != nil {
			return nil, err
		}
		for _, permission := range custom {
			if !slices.Contains(allPermissions, permission) {
				return nil, management.ErrInvalid
			}
			permissions = append(permissions, permission)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(permissions)
	return slices.Compact(permissions), nil
}

func (s *Store) Roles(ctx context.Context) ([]Role, error) {
	out := []Role{}
	for _, id := range []string{Admin, ReadOnly, NoManagement} {
		out = append(out, Role{ID: id, Name: id, Permissions: RolePermissions(id), BuiltIn: true})
	}
	rows, err := s.DB.Read().QueryContext(ctx, `SELECT id,name,description,permissions,revision FROM management_roles ORDER BY name,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var role Role
		var encoded string
		if err := rows.Scan(&role.ID, &role.Name, &role.Description, &encoded, &role.Revision); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(encoded), &role.Permissions); err != nil {
			return nil, err
		}
		out = append(out, role)
	}
	return out, rows.Err()
}

func canGrant(actor Principal, permissions []permission.Permission) bool {
	for _, permission := range permissions {
		if !actor.Allows(permission) {
			return false
		}
	}
	return true
}

func (s *Store) SaveRole(ctx context.Context, actor Principal, role Role) (Role, error) {
	if !actor.Allows(permission.RolesWrite) || !canGrant(actor, role.Permissions) {
		return Role{}, management.ErrForbidden
	}
	role.Name = strings.TrimSpace(role.Name)
	if role.BuiltIn || role.ID == Admin || role.ID == ReadOnly || role.ID == NoManagement || len(role.ID) > 128 || role.Name == "" || len(role.Name) > 128 || !utf8.ValidString(role.Name) || len(role.Description) > 2048 || !utf8.ValidString(role.Description) || len(role.Permissions) > len(allPermissions) || role.Revision >= 1<<53-1 {
		return Role{}, management.ErrInvalid
	}
	for _, p := range role.Permissions {
		if !slices.Contains(allPermissions, p) {
			return Role{}, management.ErrInvalid
		}
	}
	role.Permissions = slices.Clone(role.Permissions)
	slices.Sort(role.Permissions)
	role.Permissions = slices.Compact(role.Permissions)
	if role.Permissions == nil {
		role.Permissions = []permission.Permission{}
	}
	tx, err := s.DB.Write().BeginTx(ctx, nil)
	if err != nil {
		return Role{}, err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err = FreshActor(ctx, tx, actor)
	if err != nil {
		return Role{}, err
	}
	if !actor.Allows(permission.RolesWrite) {
		return Role{}, management.ErrForbidden
	}

	if !canGrant(actor, role.Permissions) {
		return Role{}, management.ErrForbidden
	}
	var before *Role
	if role.ID == "" {
		if role.Revision != 0 {
			return Role{}, management.ErrConflict
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM management_roles`).Scan(&count); err != nil {
			return Role{}, err
		}
		if count >= 128 {
			return Role{}, management.ErrConflict
		}
		role.ID = uuid.New().String()
	} else {
		prior, err := loadRole(ctx, tx, role.ID)
		if err != nil {
			return Role{}, err
		}
		if !canGrant(actor, prior.Permissions) {
			return Role{}, management.ErrForbidden
		}
		if prior.Revision != role.Revision {
			return Role{}, management.ErrConflict
		}
		before = &prior
	}
	role.Revision++
	encoded, err := json.Marshal(role.Permissions)
	if err != nil {
		return Role{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO management_roles(id,name,description,permissions,revision) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,description=excluded.description,permissions=excluded.permissions,revision=excluded.revision`, role.ID, role.Name, role.Description, string(encoded), role.Revision); err != nil {
		return Role{}, management.ErrConflict
	}
	if err := revokeExceedingGrantsForRole(ctx, tx, role.ID); err != nil {
		return Role{}, err
	}
	ctx, err = audit.WithChanges(ctx, before, role)
	if err != nil {
		return Role{}, err
	}
	if err := audit.Record(ctx, tx, "role.updated", actor.UserID, role.ID); err != nil {
		return Role{}, err
	}
	return role, tx.Commit()
}

func loadRole(ctx context.Context, tx *sql.Tx, id string) (Role, error) {
	var role Role
	var encoded string
	err := tx.QueryRowContext(ctx, `SELECT id,name,description,permissions,revision FROM management_roles WHERE id=?`, id).Scan(&role.ID, &role.Name, &role.Description, &encoded, &role.Revision)
	if err == nil {
		err = json.Unmarshal([]byte(encoded), &role.Permissions)
	}
	return role, err
}

func (s *Store) DeleteRole(ctx context.Context, actor Principal, id string, revision uint64) error {
	if !actor.Allows(permission.RolesWrite) {
		return management.ErrForbidden
	}
	if id == Admin || id == ReadOnly || id == NoManagement {
		return management.ErrForbidden
	}
	tx, err := s.DB.Write().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err = FreshActor(ctx, tx, actor)
	if err != nil {
		return err
	}
	if !actor.Allows(permission.RolesWrite) {
		return management.ErrForbidden
	}

	role, err := loadRole(ctx, tx, id)
	if err != nil {
		return err
	}
	if !canGrant(actor, role.Permissions) {
		return management.ErrForbidden
	}
	if role.Revision != revision {
		return management.ErrConflict
	}
	holders, err := roleHolders(ctx, tx, id)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM management_roles WHERE id=?`, id); err != nil {
		return management.ErrConflict
	}
	for _, holder := range holders {
		if err := revokeExceedingGrants(ctx, tx, holder); err != nil {
			return err
		}
	}
	ctx, err = audit.WithChanges(ctx, role, nil)
	if err != nil {
		return err
	}
	if err := audit.Record(ctx, tx, "role.deleted", actor.UserID, id); err != nil {
		return err
	}
	return tx.Commit()
}

func roleAssignment(ctx context.Context, tx *sql.Tx, owner string) (RoleAssignment, error) {
	out := RoleAssignment{UserID: owner, RoleIDs: []string{}}
	if err := tx.QueryRowContext(ctx, `SELECT role,disabled,credential IS NOT NULL FROM management_users WHERE id=?`, owner).Scan(&out.BaseRole, &out.Disabled, &out.Enrolled); err != nil {
		return out, err
	}
	err := tx.QueryRowContext(ctx, `SELECT revision FROM management_role_assignments WHERE user_id=?`, owner).Scan(&out.Revision)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT role_id FROM management_user_roles WHERE user_id=? ORDER BY role_id`, owner)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return out, err
		}
		out.RoleIDs = append(out.RoleIDs, id)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return out, err
	}
	out.Permissions, err = EffectivePermissions(ctx, tx, owner, out.BaseRole)
	if out.Disabled || !out.Enrolled {
		out.Permissions = []permission.Permission{}
	}
	return out, err
}

func (s *Store) RoleAssignment(ctx context.Context, actor Principal, owner string) (RoleAssignment, error) {
	if owner != actor.UserID && !actor.Allows(permission.RolesRead) {
		return RoleAssignment{}, management.ErrForbidden
	}
	tx, err := s.DB.Read().BeginTx(ctx, nil)
	if err != nil {
		return RoleAssignment{}, err
	}
	defer func() { _ = tx.Rollback() }()
	return roleAssignment(ctx, tx, owner)
}

func (s *Store) AssignRoles(ctx context.Context, actor Principal, owner string, revision uint64, ids []string) (RoleAssignment, error) {
	if !actor.Allows(permission.RolesWrite) || !actor.Allows(permission.UsersManage) {
		return RoleAssignment{}, management.ErrForbidden
	}
	if len(ids) > 32 || revision >= 1<<53-1 {
		return RoleAssignment{}, management.ErrInvalid
	}
	ids = slices.Clone(ids)
	slices.Sort(ids)
	if len(slices.Compact(slices.Clone(ids))) != len(ids) {
		return RoleAssignment{}, management.ErrInvalid
	}
	tx, err := s.DB.Write().BeginTx(ctx, nil)
	if err != nil {
		return RoleAssignment{}, err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err = FreshActor(ctx, tx, actor)
	if err != nil {
		return RoleAssignment{}, err
	}
	if !actor.Allows(permission.RolesWrite) {
		return RoleAssignment{}, management.ErrForbidden
	}

	if !actor.Allows(permission.UsersManage) {
		return RoleAssignment{}, management.ErrForbidden
	}
	before, err := roleAssignment(ctx, tx, owner)
	if err != nil {
		return RoleAssignment{}, err
	}
	declared, err := EffectivePermissions(ctx, tx, owner, before.BaseRole)
	if err != nil {
		return RoleAssignment{}, err
	}
	if !canGrant(actor, declared) {
		return RoleAssignment{}, management.ErrForbidden
	}
	if before.Revision != revision {
		return RoleAssignment{}, management.ErrConflict
	}
	for _, id := range ids {
		role, err := loadRole(ctx, tx, id)
		if err != nil {
			return RoleAssignment{}, management.ErrInvalid
		}
		if !canGrant(actor, role.Permissions) {
			return RoleAssignment{}, management.ErrForbidden
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM management_user_roles WHERE user_id=?`, owner); err != nil {
		return RoleAssignment{}, err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `INSERT INTO management_user_roles(user_id,role_id) VALUES(?,?)`, owner, id); err != nil {
			return RoleAssignment{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO management_role_assignments(user_id,revision) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET revision=excluded.revision`, owner, revision+1); err != nil {
		return RoleAssignment{}, err
	}
	if err := revokeExceedingGrants(ctx, tx, owner); err != nil {
		return RoleAssignment{}, err
	}
	after, err := roleAssignment(ctx, tx, owner)
	if err != nil {
		return RoleAssignment{}, err
	}
	ctx, err = audit.WithChanges(ctx, before, after)
	if err != nil {
		return RoleAssignment{}, err
	}
	if err := audit.Record(ctx, tx, "role.assigned", actor.UserID, owner); err != nil {
		return RoleAssignment{}, err
	}
	return after, tx.Commit()
}
