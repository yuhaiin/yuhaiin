package audit

import (
	"testing"
	"time"
)

// This deliberately uses APIs present before phase 3, allowing the same fixture
// to measure baseline and current private-database transactions.
func seedAuditHistory(b *testing.B, s *Log) {
	b.Helper()
	if _, err := s.db.Write().ExecContext(b.Context(), `WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<10000) INSERT INTO management_security_events(occurred_at,event,actor_id,subject_id) SELECT ?,'benchmark.updated','actor','resource' FROM ids`, time.Now().Unix()); err != nil {
		b.Fatal(err)
	}
}
func BenchmarkManagementAuditTransaction(b *testing.B) {
	s := testLog(b)
	seedAuditHistory(b, s)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		tx, err := s.db.Write().BeginTx(ctx, nil)
		if err != nil {
			b.Fatal(err)
		}
		if err = Record(ctx, tx, "benchmark.updated", "actor", "resource"); err != nil {
			_ = tx.Rollback()
			b.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkManagementAuditWithOutboxAndLocalAck(b *testing.B) {
	s := testLog(b)
	seedAuditHistory(b, s)
	if _, err := s.db.Write().ExecContext(b.Context(), `UPDATE management_audit_settings SET forward_enabled=1,forward_endpoint='https://siem.example'`); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		tx, err := s.db.Write().BeginTx(b.Context(), nil)
		if err != nil {
			b.Fatal(err)
		}
		if err = Record(WithInfo(b.Context(), Info{Changes: `{"before":{"revision":1},"after":{"revision":2}}`}), tx, "benchmark.updated", "actor", "resource"); err != nil {
			_ = tx.Rollback()
			b.Fatal(err)
		}
		if _, err = tx.ExecContext(b.Context(), `DELETE FROM management_audit_outbox`); err != nil {
			_ = tx.Rollback()
			b.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			b.Fatal(err)
		}
	}
}
