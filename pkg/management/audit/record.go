// Package audit is the private, durable record of management security events.
package audit

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
)

const auditColumns = `id,occurred_at,event,actor_id,subject_id,source,request_method,request_path,credential_id,result,changes_json,auth_method,policy_revision,reason`

func scanAuditEvent(row interface{ Scan(...any) error }) (Event, error) {
	var e Event
	err := row.Scan(&e.ID, &e.OccurredAt, &e.Event, &e.ActorID, &e.SubjectID, &e.Source, &e.Method, &e.Path, &e.CredentialID, &e.Result, &e.Changes, &e.AuthMethod, &e.PolicyRevision, &e.Reason)
	return e, err
}

// The caller commits the event and the management mutation in the same private
// transaction. Export failures never roll back a locally committed change.
func Record(ctx context.Context, tx *sql.Tx, event, actor, subject string) (err error) {
	log, _ := ctx.Value(auditLogKey{}).(*Log)
	defer func() {
		if err != nil && log != nil {
			log.failures.Add(1)
		}
	}()
	info := InfoFrom(ctx)
	by, _ := ctx.Value(auditActorKey{}).(auditActor)
	method := by.method
	if method == "" {
		method, _ = ctx.Value(auditLoginKey{}).(string)
	}
	if method == "" {
		method = "local"
	}
	result, reason := "succeeded", info.Reason
	if strings.HasSuffix(event, ".failed") || strings.HasSuffix(event, ".denied") {
		result = "failed"
		if reason == "" {
			reason = event
		}
	}
	changes := info.Changes
	if len(changes) > 16<<10 {
		encoded, _ := json.Marshal(struct {
			Truncated bool `json:"truncated"`
			Bytes     int  `json:"bytes"`
		}{true, len(changes)})
		changes = string(encoded)
	}
	now := time.Now().Unix()
	row, err := tx.ExecContext(ctx, `INSERT INTO management_security_events(occurred_at,event,actor_id,subject_id,source,request_method,request_path,credential_id,result,changes_json,auth_method,policy_revision,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, now, event, actor, subject, info.Source, info.Method, info.Path, by.credentialID, result, changes, method, info.PolicyRevision, reason)
	if err != nil {
		return err
	}
	id, err := row.LastInsertId()
	if err != nil {
		return err
	}
	cfg, err := readAuditConfiguration(ctx, tx)
	if err != nil {
		return err
	}
	if err = pruneAudit(ctx, tx, cfg.Settings, now); err != nil {
		return err
	}
	if cfg.ForwardEnabled {
		var count int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM management_audit_outbox`).Scan(&count); err != nil {
			return err
		}
		if count >= cfg.OutboxLimit {
			_, err = tx.ExecContext(ctx, `UPDATE management_audit_delivery SET dropped=dropped+1 WHERE id=1`)
		} else {
			payload, encodeErr := json.Marshal(auditRecord(Event{ID: id, OccurredAt: now, Event: event, ActorID: actor, SubjectID: subject, Source: info.Source, Method: info.Method, Path: info.Path, CredentialID: by.credentialID, Result: result, Changes: changes, AuthMethod: method, PolicyRevision: info.PolicyRevision, Reason: reason}))
			if encodeErr != nil {
				return encodeErr
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO management_audit_outbox(event_id,payload,created_at) VALUES(?,?,?)`, id, string(payload), now)
		}
		if err != nil {
			return err
		}
	}
	// The worker also polls after commit; an early wake cannot lose a record.
	if log != nil {
		if f := log.forwarder.Load(); f != nil {
			f.wake()
		}
	}
	return nil
}

// Log is the private record of management security events.
type Log struct {
	db        *sqldb.DB
	failures  atomic.Uint64
	forwarder atomic.Pointer[Forwarder]
}

func NewLog(db *sqldb.DB) *Log { return &Log{db: db} }

// write records an event that belongs to no other transaction. A failure is
// only counted: it must not turn a denied request into another error.
func (l *Log) Write(ctx context.Context, event, actor, subject string) {
	ctx = WithLog(ctx, l)
	tx, err := l.db.Write().BeginTx(ctx, nil)
	if err != nil {
		l.failures.Add(1)
		return
	}
	defer func() { _ = tx.Rollback() }()
	if Record(ctx, tx, event, actor, subject) == nil {
		if tx.Commit() != nil {
			l.failures.Add(1)
		}
	}
}

// OAuthDetails is the structured, secret-free part of an OAuth audit event.
type OAuthDetails struct {
	ClientID     string   `json:"clientId,omitempty"`
	Resource     string   `json:"resource,omitempty"`
	GrantID      string   `json:"grantId,omitempty"`
	CredentialID string   `json:"credentialId,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	Reason       string   `json:"-"`
	Changes      string   `json:"-"`
}

func WithReason(ctx context.Context, reason string) context.Context {
	info := InfoFrom(ctx)
	info.Reason = reason
	return WithInfo(ctx, info)
}

// RecordOAuth writes an OAuth event through the shared security audit.
// Token values, client secrets, codes and PKCE verifiers never reach it.
func RecordOAuth(ctx context.Context, tx *sql.Tx, event, actor, subject string, details OAuthDetails) error {
	info := InfoFrom(ctx)
	if details.Reason != "" {
		info.Reason = details.Reason
	}
	encoded, _ := json.Marshal(struct {
		OAuth   OAuthDetails `json:"oauth"`
		Changes string       `json:"changes,omitempty"`
	}{details, details.Changes})
	info.Changes = string(encoded)
	return Record(WithInfo(ctx, info), tx, event, actor, subject)
}
