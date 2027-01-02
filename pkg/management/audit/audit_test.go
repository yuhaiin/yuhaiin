package audit

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/management"
)

func enableTestAudit(t *testing.T, s *Log, limit int) Settings {
	t.Helper()
	_, err := s.db.Write().ExecContext(t.Context(), `UPDATE management_audit_settings SET forward_enabled=1,forward_endpoint='https://siem.example/events',outbox_limit=? WHERE id=1`, limit)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Settings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
func appendTestAudit(t *testing.T, s *Log, event, subject string) {
	t.Helper()
	ctx := WithActor(WithLog(t.Context(), s), "credential", "token")
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = Record(ctx, tx, event, "actor", subject); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
func TestAuditCursorExactIDsFiltersAndPinnedUpper(t *testing.T) {
	s := testLog(t)
	if _, err := s.db.Write().ExecContext(t.Context(), `UPDATE management_audit_settings SET max_age_days=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Write().ExecContext(t.Context(), `INSERT INTO management_security_events(id,occurred_at,event,actor_id,subject_id) VALUES(9007199254740993,100,'policy.updated','a','100%_resource'),(9007199254740995,200,'policy.updated','b','ordinary'),(9007199254740998,300,'policy.denied','a','100%_resource')`); err != nil {
		t.Fatal(err)
	}
	page, err := s.Page(t.Context(), Query{Limit: 1})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != "9007199254740998" || page.NextCursor == "" {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	appendTestAudit(t, s, "new.updated", "new")
	next, err := s.Page(t.Context(), Query{Cursor: page.NextCursor, Limit: 1})
	if err != nil || len(next.Items) != 1 || next.Items[0].ID != "9007199254740995" {
		t.Fatalf("next=%+v err=%v", next, err)
	}
	filtered, err := s.Page(t.Context(), Query{ActorID: "a", Search: "%_", From: 100, To: 250, Event: "policy.updated"})
	if err != nil || len(filtered.Items) != 1 || filtered.Items[0].ID != "9007199254740993" {
		t.Fatalf("filter=%+v err=%v", filtered, err)
	}
	for _, q := range []Query{{Limit: 1001}, {From: -1}, {From: 3, To: 2}, {Cursor: "invalid"}, {Search: strings.Repeat("x", 257)}} {
		if _, err := s.Page(t.Context(), q); !errors.Is(err, management.ErrInvalid) {
			t.Fatalf("accepted %+v: %v", q, err)
		}
	}
	if _, err := s.db.Write().ExecContext(t.Context(), `UPDATE management_audit_settings SET instance_id='other'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Page(t.Context(), Query{Cursor: page.NextCursor}); !errors.Is(err, management.ErrInvalid) {
		t.Fatalf("cross-instance cursor: %v", err)
	}
}
func TestAuditQueueOverflowRetentionAndMetadata(t *testing.T) {
	s := testLog(t)
	enableTestAudit(t, s, 64)
	for i := range 66 {
		appendTestAudit(t, s, "permission.denied", strconv.Itoa(i))
	}
	status, err := s.Status(t.Context())
	if err != nil || status.Backlog != 64 || status.Dropped != "2" {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	events, err := s.Events(t.Context())
	if err != nil || len(events) != 66 || events[0].AuthMethod != "token" || events[0].Reason != "permission.denied" || events[0].CredentialID != "credential" {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	if _, err := s.db.Write().ExecContext(t.Context(), `UPDATE management_security_events SET occurred_at=1; UPDATE management_audit_outbox SET created_at=1`); err != nil {
		t.Fatal(err)
	}
	appendTestAudit(t, s, "local.updated", "new")
	status, err = s.Status(t.Context())
	if err != nil || status.Backlog != 1 || status.Dropped != "66" {
		t.Fatalf("expired=%+v err=%v", status, err)
	}
	events, err = s.Events(t.Context())
	if err != nil || len(events) != 1 {
		t.Fatalf("retained=%d err=%v", len(events), err)
	}
	// Count retention counts actual rows even when IDs have large gaps.
	if _, err = s.db.Write().ExecContext(t.Context(), `UPDATE management_audit_settings SET max_events=1000,forward_enabled=0`); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Write().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1010 {
		if _, err = tx.ExecContext(t.Context(), `INSERT INTO management_security_events(id,occurred_at,event,actor_id,subject_id) VALUES(?,?,?,?,?)`, int64(10000+i*3), time.Now().Unix(), "gap.updated", "a", ""); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := readAuditConfiguration(t.Context(), tx)
	if err != nil {
		t.Fatal(err)
	}
	if err = pruneAudit(t.Context(), tx, cfg.Settings, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = s.db.Read().QueryRowContext(t.Context(), `SELECT count(*) FROM management_security_events`).Scan(&count); err != nil || count != 1000 {
		t.Fatalf("count=%d err=%v", count, err)
	}
}

type auditSenderFunc func(context.Context, auditConfiguration, []Entry) error

func (f auditSenderFunc) send(ctx context.Context, cfg auditConfiguration, r []Entry) error {
	return f(ctx, cfg, r)
}
func TestAuditForwarderRetriesRestartAndRevisionAck(t *testing.T) {
	s := testLog(t)
	enableTestAudit(t, s, 64)
	appendTestAudit(t, s, "policy.updated", "policy")
	sender := auditSenderFunc(func(context.Context, auditConfiguration, []Entry) error {
		return auditDeliveryError("delivery_http_rejected")
	})
	f := &Forwarder{log: s, sender: sender}
	if _, err := f.drain(t.Context()); err == nil {
		t.Fatal("delivery failure not reported")
	}
	status, _ := s.Status(t.Context())
	if status.Backlog != 1 || status.DeliveryFailures != "1" || status.LastError != "delivery_http_rejected" {
		t.Fatalf("failure %+v", status)
	}
	// Simulate a restarted worker on the same durable outbox.
	f = &Forwarder{log: s, sender: auditSenderFunc(func(ctx context.Context, _ auditConfiguration, records []Entry) error {
		if len(records) != 1 || records[0].SubjectID != "policy" {
			t.Fatalf("records=%+v", records)
		}
		_, err := s.db.Write().ExecContext(ctx, `UPDATE management_audit_settings SET revision=revision+1`)
		return err
	})}
	if _, err := f.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	status, _ = s.Status(t.Context())
	if status.Backlog != 1 || status.Delivered != "0" {
		t.Fatalf("stale target ACK %+v", status)
	}
	f.sender = auditSenderFunc(func(context.Context, auditConfiguration, []Entry) error { return nil })
	if _, err := f.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	status, _ = s.Status(t.Context())
	if status.Backlog != 0 || status.Delivered != "1" || status.LastError != "" {
		t.Fatalf("ack %+v", status)
	}
}
func TestAuditForwarderCancellationAndSingleton(t *testing.T) {
	s := testLog(t)
	enableTestAudit(t, s, 64)
	appendTestAudit(t, s, "policy.updated", "policy")
	started := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	var calls atomic.Int32
	f, err := NewForwarder(t.Context(), s, auditSenderFunc(func(ctx context.Context, _ auditConfiguration, _ []Entry) error {
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		select {
		case cancelled <- struct{}{}:
		default:
		}
		return ctx.Err()
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewForwarder(t.Context(), s, nil); !errors.Is(err, management.ErrConflict) {
		t.Fatalf("duplicate worker %v", err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not start")
	}
	f.changed()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("inflight target not cancelled")
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	status, _ := s.Status(t.Context())
	if status.Running || status.Backlog != 1 {
		t.Fatalf("closed %+v", status)
	}
}

func TestAuditLargeDiffIsBoundedAndRevisionCaptured(t *testing.T) {
	s := testLog(t)
	ctx, err := WithChanges(t.Context(), nil, struct {
		Revision uint64 `json:"revision"`
		Name     string `json:"name"`
	}{42, strings.Repeat("x", 20000)})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Write().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = Record(ctx, tx, "policy.updated", "actor", "policy"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	page, err := s.Page(t.Context(), Query{})
	if err != nil || len(page.Items) != 1 || page.Items[0].PolicyRevision != "42" || len(page.Items[0].Changes) > 100 || !strings.Contains(page.Items[0].Changes, `"truncated":true`) {
		t.Fatalf("page=%+v err=%v", page, err)
	}
}
func TestAuditEndpointValidation(t *testing.T) {
	base := Settings{Revision: 1, MaxEvents: 1000, OutboxLimit: 64, Transport: "https", ForwardEnabled: true}
	for _, endpoint := range []string{"http://siem.example", "https://user:secret@siem.example", "https://siem.example?token=secret", "https://siem.example#secret", "https://siem.example?"} {
		cfg := base
		cfg.Endpoint = endpoint
		if validAuditSettings(cfg) {
			t.Fatalf("unsafe endpoint %s", endpoint)
		}
	}
}

func testLog(t testing.TB) *Log {
	t.Helper()
	db, err := storagesqlite.OpenManagement(t.Context(), filepath.Join(t.TempDir(), "management.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewLog(db.DB())
}
