package audit

import (
	"context"
	"database/sql"
	"net/url"
	"strings"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/management"
)

type auditRowReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readAuditConfiguration(ctx context.Context, q auditRowReader) (auditConfiguration, error) {
	var out auditConfiguration
	err := q.QueryRowContext(ctx, `SELECT instance_id,revision,max_events,max_age_days,forward_enabled,forward_transport,forward_endpoint,forward_token,outbox_limit FROM management_audit_settings WHERE id=1`).Scan(&out.InstanceID, &out.Revision, &out.MaxEvents, &out.MaxAgeDays, &out.ForwardEnabled, &out.Transport, &out.Endpoint, &out.token, &out.OutboxLimit)
	out.TokenConfigured = out.token != ""
	out.EndpointConfigured = out.Endpoint != ""
	if target, parseErr := url.Parse(out.Endpoint); parseErr == nil && out.Endpoint != "" {
		out.Destination = target.Scheme + "://" + target.Host
	}
	return out, err
}
func (l *Log) Settings(ctx context.Context) (Settings, error) {
	cfg, err := readAuditConfiguration(ctx, l.db.Read())
	return publicAuditSettings(cfg), err
}

// Forwarding URLs can contain reusable webhook proofs in their path. Only
// the origin is public; blank writes preserve the private destination.
func publicAuditSettings(cfg auditConfiguration) Settings {
	out := cfg.Settings
	out.Endpoint = ""
	return out
}
func validAuditSettings(cfg Settings) bool {
	if cfg.MaxEvents < 1000 || cfg.MaxEvents > 100000 || cfg.MaxAgeDays < 0 || cfg.MaxAgeDays > 3650 || cfg.OutboxLimit < 64 || cfg.OutboxLimit > 16384 || cfg.Revision == 0 || cfg.Revision > (1<<53)-1 || len(cfg.Endpoint) > 2048 {
		return false
	}
	if cfg.Transport != "https" && cfg.Transport != "syslog-tls" {
		return false
	}
	if cfg.Endpoint == "" {
		return !cfg.ForwardEnabled
	}
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return false
	}
	if cfg.Transport == "https" {
		return endpoint.Scheme == "https"
	}
	return endpoint.Scheme == "tls" && (endpoint.Path == "" || endpoint.Path == "/")
}

// Authorizer rechecks the caller inside tx and returns its user ID.
type Authorizer func(ctx context.Context, tx *sql.Tx) (actor string, err error)

// SaveSettings replaces the settings. authorize decides inside the write
// transaction whether the request is allowed and returns the acting user.
func (l *Log) SaveSettings(ctx context.Context, authorize Authorizer, request SettingsRequest) (Settings, error) {
	if len(request.Token) > 4096 || strings.ContainsAny(request.Token, "\r\n") {
		return Settings{}, management.ErrInvalid
	}
	tx, err := l.db.Write().BeginTx(ctx, nil)
	if err != nil {
		return Settings{}, err
	}
	defer func() { _ = tx.Rollback() }()
	actor, err := authorize(ctx, tx)
	if err != nil {
		return Settings{}, err
	}
	before, err := readAuditConfiguration(ctx, tx)
	if err != nil {
		return Settings{}, err
	}
	if request.Revision != before.Revision || before.Revision >= (1<<53)-1 {
		return Settings{}, management.ErrConflict
	}
	var queued int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM management_audit_outbox`).Scan(&queued); err != nil {
		return Settings{}, err
	}
	if request.OutboxLimit < queued {
		return Settings{}, management.ErrConflict
	}
	token := before.token
	if request.ClearToken {
		token = ""
	} else if request.Token != "" {
		token = request.Token
	}
	after := request.Settings
	after.InstanceID = before.InstanceID
	after.Revision++
	after.TokenConfigured = token != ""
	after.Endpoint = before.Endpoint
	if request.ClearEndpoint {
		after.Endpoint = ""
	} else if request.Endpoint != "" {
		after.Endpoint = request.Endpoint
	}
	after.EndpointConfigured = after.Endpoint != ""
	after.Destination = ""
	if target, parseErr := url.Parse(after.Endpoint); parseErr == nil && after.Endpoint != "" {
		after.Destination = target.Scheme + "://" + target.Host
	}
	if !validAuditSettings(after) {
		return Settings{}, management.ErrInvalid
	}
	if after.Transport == "syslog-tls" && token != "" {
		return Settings{}, management.ErrInvalid
	}
	if _, err := tx.ExecContext(ctx, `UPDATE management_audit_settings SET revision=?,max_events=?,max_age_days=?,forward_enabled=?,forward_transport=?,forward_endpoint=?,forward_token=?,outbox_limit=? WHERE id=1`, after.Revision, after.MaxEvents, after.MaxAgeDays, after.ForwardEnabled, after.Transport, after.Endpoint, token, after.OutboxLimit); err != nil {
		return Settings{}, err
	}
	publicAfter := publicAuditSettings(auditConfiguration{Settings: after})
	afterMetadata := struct {
		Settings
		EndpointChanged bool `json:"endpointChanged"`
		TokenChanged    bool `json:"tokenChanged"`
	}{Settings: publicAfter, EndpointChanged: before.Endpoint != after.Endpoint, TokenChanged: before.token != token}
	if ctx, err = WithChanges(ctx, publicAuditSettings(before), afterMetadata); err != nil {
		return Settings{}, err
	}
	if err := Record(ctx, tx, "security.audit_settings_updated", actor, "management-audit"); err != nil {
		return Settings{}, err
	}
	if err := tx.Commit(); err != nil {
		return Settings{}, err
	}
	if forwarder := l.forwarder.Load(); forwarder != nil {
		forwarder.changed()
	}
	return publicAfter, nil
}
func pruneAudit(ctx context.Context, tx *sql.Tx, cfg Settings, now int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM management_security_events WHERE id IN (SELECT id FROM management_security_events ORDER BY id LIMIT (SELECT max(0,retained_events-?) FROM management_audit_settings WHERE id=1))`, cfg.MaxEvents); err != nil {
		return err
	}
	if cfg.MaxAgeDays == 0 {
		return nil
	}
	cutoff := now - int64(cfg.MaxAgeDays)*int64((24*time.Hour)/time.Second)
	if _, err := tx.ExecContext(ctx, `DELETE FROM management_security_events WHERE occurred_at<?`, cutoff); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM management_audit_outbox WHERE created_at<?`, cutoff)
	if err != nil {
		return err
	}
	dropped, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if dropped > 0 {
		_, err = tx.ExecContext(ctx, `UPDATE management_audit_delivery SET dropped=dropped+? WHERE id=1`, dropped)
	}
	return err
}
