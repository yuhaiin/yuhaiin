package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/Asutorufa/yuhaiin/pkg/httpapi"
	"github.com/Asutorufa/yuhaiin/pkg/management"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	permission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

const secretAccessHeader = "X-Yuhaiin-Secret-Access"

func (s *Server) secretCapabilities(w http.ResponseWriter, r *http.Request, pattern string, p identity.Principal) (context.Context, bool) {
	reveal := r.Header.Get(secretAccessHeader)
	if reveal != "" && reveal != "reveal" {
		authError(w, http.StatusBadRequest)
		return nil, false
	}
	raw := rawSecretAccess(r, pattern)
	if reveal != "" || raw {
		if !p.Allows(permission.SecretsRead) {
			authError(w, http.StatusForbidden)
			return nil, false
		}
		if err := s.Store.AuthorizeSecretRetrieval(r.Context(), p, pattern); err != nil {
			authError(w, http.StatusServiceUnavailable)
			return nil, false
		}
	}
	// These operations bypass typed configuration merging. Record their durable
	// authorization before invoking any side effect.
	if access := httpapi.PatternSecretAccess(pattern); access == httpapi.SecretManage || access == httpapi.SecretExecute {
		execute := access == httpapi.SecretExecute
		if !p.Allows(permission.SecretsManage) || execute && !p.Allows(permission.SystemExecute) {
			authError(w, http.StatusForbidden)
			return nil, false
		}
		change := secret.Change{Resource: pattern, Secrets: true, Execute: execute}
		if err := s.Store.AuthorizeSensitiveChange(r.Context(), p, change); err != nil {
			authError(w, http.StatusServiceUnavailable)
			return nil, false
		}
	}
	return secret.WithCapabilities(r.Context(), secret.Capabilities{Security: p.Allows(permission.SecurityWrite), Manage: p.Allows(permission.SecretsManage), Reveal: reveal == "reveal", Execute: p.Allows(permission.SystemExecute), BeforeChange: func(ctx context.Context, change secret.Change) error {
		return s.Store.AuthorizeSensitiveChange(ctx, p, change)
	}, AuthorizeRetrieval: func(ctx context.Context, resource string) error {
		// The same audited check as raw HTTP log and profile retrieval,
		// applied by the operation itself whatever the transport.
		err := s.Store.AuthorizeSecretRetrieval(ctx, p, resource)
		if err != nil && !errors.Is(err, management.ErrForbidden) {
			return errors.Join(secret.ErrAudit, err)
		}
		return err
	}, Revalidate: func(ctx context.Context) (secret.Capabilities, error) {
		proof, kind := credentials(r)
		current, err := s.authenticate(ctx, r.URL.Path, proof, kind)
		if err != nil || !current.Allows(s.Permissions[pattern]) {
			return secret.Capabilities{}, management.ErrForbidden
		}
		return secret.Capabilities{Security: current.Allows(permission.SecurityWrite), Manage: current.Allows(permission.SecretsManage), Execute: current.Allows(permission.SystemExecute)}, nil
	}}), true
}

// rawSecretAccess reports whether the response holds secrets that redaction
// cannot find: profiles and logs.
func rawSecretAccess(r *http.Request, pattern string) bool {
	return strings.HasPrefix(r.URL.Path, "/debug/") || httpapi.PatternSecretAccess(pattern) == httpapi.SecretReveal
}
