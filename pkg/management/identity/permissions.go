// Package identity owns local identities for the management HTTP API: users,
// groups, roles, sessions, tokens and passwords.
// Its identities and permissions are unrelated to network traffic identities.
package identity

import (
	"context"
	"slices"

	"github.com/Asutorufa/yuhaiin/pkg/management/audit"
	"github.com/Asutorufa/yuhaiin/pkg/management/permission"
)

const (
	Admin        = "admin"
	ReadOnly     = "read-only"
	NoManagement = "none"
)

var allPermissions = permission.Values()

// RolePermissions returns a copy; callers cannot mutate the role registry.
// Custom roles extend these protected built-ins through the private store.
func RolePermissions(role string) []permission.Permission {
	if role == Admin {
		return slices.Clone(allPermissions)
	}
	if role == NoManagement {
		return []permission.Permission{permission.IdentityRead, permission.ProxyCredentialsOwn, permission.UsageOwn}
	}
	if role == ReadOnly {
		return []permission.Permission{permission.NodesRead, permission.InboundsRead, permission.RoutesRead, permission.ResolverRead,
			permission.ConnectionsRead, permission.DNSHistoryRead, permission.GatewayRead, permission.CertificatesRead, permission.TrafficAccessRead, permission.ResourceRead, permission.RolesRead, permission.SettingsRead, permission.MetricsRead, permission.IdentityRead, permission.TokensOwn, permission.ProxyCredentialsOwn, permission.UsageOwn, permission.UsageRead, permission.MCPConnect}
	}
	return nil
}

type Principal struct {
	CredentialID   string                  `json:"credentialId"`
	UserID         string                  `json:"userId"`
	CredentialType string                  `json:"credentialType"`
	AuthMethod     string                  `json:"authMethod,omitempty"`
	Permissions    []permission.Permission `json:"permissions"`
	// OAuth access tokens also identify the client, the grant and the single
	// resource (audience) the token was issued for.
	ClientID string `json:"clientId,omitempty"`
	GrantID  string `json:"grantId,omitempty"`
	Resource string `json:"resource,omitempty"`
}

func (p Principal) Allows(permission permission.Permission) bool {
	return permission != "" && slices.Contains(p.Permissions, permission)
}

type principalKey struct{}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	ctx = permission.WithGranted(permission.WithActorID(ctx, p.UserID), p.Permissions)
	method := p.AuthMethod
	if p.CredentialType == "token" {
		method = "token"
	}
	return audit.WithActor(context.WithValue(ctx, principalKey{}, p), p.CredentialID, method)
}

func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
