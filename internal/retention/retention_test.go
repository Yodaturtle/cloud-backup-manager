package retention

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/logging"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
)

func TestRun(t *testing.T) {
	ctx := context.Background()
	db := testutil.DB(t)
	st, err := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	old := dbtime.Format(now.Add(-400 * 24 * time.Hour))
	mid := dbtime.Format(now.Add(-120 * 24 * time.Hour))
	recent := dbtime.Format(now.Add(-10 * 24 * time.Hour))
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO servers (id, name, host, ssh_port, username, auth_type, created_at, updated_at) VALUES ('s1', 'srv', 'h', 22, 'u', 'password', ?, ?)`, old, old)
	exec(`INSERT INTO backup_jobs (id, server_id, name, created_at, updated_at) VALUES ('j1', 's1', 'job', ?, ?)`, old, old)
	run := func(id, status, at string) {
		exec(`INSERT INTO backup_runs (id, job_id, trigger, status, current_phase, created_at, updated_at, finished_at) VALUES (?, 'j1', 'manual', ?, ?, ?, ?, ?)`,
			id, status, status, at, at, at)
		exec(`INSERT INTO run_events (run_id, created_at, level, phase, message) VALUES (?, ?, 'info', 'x', 'm')`, id, at)
	}
	run("r-old-plain", "failed", old)                                           // removed
	run("r-old-point", "completed", dbtime.Format(now.Add(-399*24*time.Hour)))  // kept: restore point exists
	run("r-old-lastok", "completed", dbtime.Format(now.Add(-200*24*time.Hour))) // kept: latest completed run
	run("r-mid-failed", "failed", mid)                                          // removed
	run("r-latest", "failed", dbtime.Format(now.Add(-100*24*time.Hour)))        // kept: latest run of the job
	exec(`INSERT INTO restore_points (id, job_id, run_id, created_at, status, transfer_type, logical_bytes, physical_new_bytes, file_count, manifest_path, created_at_db)
		VALUES ('p1', 'j1', 'r-old-point', ?, 'available', 'full', 0, 0, 0, 'm', ?)`, old, old)
	exec(`INSERT INTO restore_points (id, job_id, run_id, created_at, status, transfer_type, logical_bytes, physical_new_bytes, file_count, manifest_path, created_at_db, deleted_at)
		VALUES ('p-del-old', 'j1', 'x', ?, 'deleted', 'full', 0, 0, 0, 'm', ?, ?)`, old, old, old)
	exec(`INSERT INTO restore_points (id, job_id, run_id, created_at, status, transfer_type, logical_bytes, physical_new_bytes, file_count, manifest_path, created_at_db, deleted_at)
		VALUES ('p-del-new', 'j1', 'x', ?, 'deleted', 'full', 0, 0, 0, 'm', ?, ?)`, old, old, recent)

	for i, at := range []string{old, mid, recent} {
		exec(`INSERT INTO audit_events (id, created_at, action, category, result) VALUES (?, ?, 'x', 'system', 'success')`, "a"+string(rune('0'+i)), at)
	}
	exec(`INSERT INTO notifications (id, event_type, entity_type, entity_id, title, state, opened_at, resolved_at) VALUES ('n1', 'e', 'job', 'j1', 't', 'resolved', ?, ?)`, old, old)
	exec(`INSERT INTO notifications (id, event_type, entity_type, entity_id, title, state, opened_at) VALUES ('n2', 'e', 'job', 'j1', 't', 'open', ?)`, old)
	exec(`INSERT INTO restores (id, kind, restore_point_id, job_id, target_server_id, status, options_json, created_by, created_at, finished_at)
		VALUES ('x1', 'restore', 'p1', 'j1', 's1', 'completed', '{}', 'u', ?, ?)`, old, old)
	exec(`INSERT INTO restore_events (restore_id, created_at, level, code, message) VALUES ('x1', ?, 'info', 'c', 'm')`, old)
	exec(`INSERT INTO restores (id, kind, restore_point_id, job_id, target_server_id, status, options_json, created_by, created_at)
		VALUES ('x2', 'restore', 'p1', 'j1', 's1', 'running', '{}', 'u', ?)`, old)
	exec(`INSERT INTO exports (id, restore_point_id, job_id, format, status, created_by, created_at, expires_at) VALUES ('e1', 'p1', 'j1', 'zip', 'expired', 'u', ?, ?)`, old, old)
	exec(`INSERT INTO exports (id, restore_point_id, job_id, format, status, created_by, created_at, expires_at) VALUES ('e2', 'p1', 'j1', 'zip', 'ready', 'u', ?, ?)`, old, old)
	exec(`INSERT INTO sso_seen (kind, value, last_seen_at) VALUES ('group', '/old', ?), ('group', '/new', ?)`, old, recent)

	dir := t.TempDir()
	lf, err := logging.OpenRotating(filepath.Join(dir, "application.log"), 1<<20, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	os.WriteFile(filepath.Join(dir, "application.log.1"), []byte("old\n"), 0o640)
	os.WriteFile(filepath.Join(dir, "application.log.2"), []byte("older\n"), 0o640)
	os.Chtimes(filepath.Join(dir, "application.log.1"), now.Add(-10*24*time.Hour), now.Add(-10*24*time.Hour))
	os.Chtimes(filepath.Join(dir, "application.log.2"), now.Add(-200*24*time.Hour), now.Add(-200*24*time.Hour))
	lf.Write([]byte("current\n"))

	s := New(db, st, audit.NewRecorder(db, log), log, lf)
	res := s.Run(ctx, now, audit.Actor{})
	if len(res.Errors) > 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	count := func(q string, args ...any) int {
		var n int
		if err := db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var runs []string
	rows, _ := db.QueryContext(ctx, `SELECT id FROM backup_runs ORDER BY id`)
	for rows.Next() {
		var id string
		rows.Scan(&id)
		runs = append(runs, id)
	}
	rows.Close()
	if b, _ := json.Marshal(runs); string(b) != `["r-latest","r-old-lastok","r-old-point"]` {
		t.Errorf("runs: %s", b)
	}
	if n := count(`SELECT COUNT(*) FROM run_events`); n != 3 {
		t.Errorf("run events: %d", n)
	}
	// Audit: default 365 days → only the oldest goes.
	if n := count(`SELECT COUNT(*) FROM audit_events WHERE action = 'x'`); n != 2 {
		t.Errorf("audit: %d", n)
	}
	if count(`SELECT COUNT(*) FROM notifications WHERE id = 'n1'`) != 0 || count(`SELECT COUNT(*) FROM notifications WHERE id = 'n2'`) != 1 {
		t.Error("notifications: resolved old must go, open must stay")
	}
	if count(`SELECT COUNT(*) FROM restores WHERE id = 'x1'`) != 0 || count(`SELECT COUNT(*) FROM restore_events`) != 0 || count(`SELECT COUNT(*) FROM restores WHERE id = 'x2'`) != 1 {
		t.Error("restores: finished old must go with events, running must stay")
	}
	if count(`SELECT COUNT(*) FROM exports WHERE id = 'e1'`) != 0 || count(`SELECT COUNT(*) FROM exports WHERE id = 'e2'`) != 1 {
		t.Error("exports: only expired records are removed here")
	}
	if count(`SELECT COUNT(*) FROM restore_points WHERE id = 'p-del-old'`) != 0 || count(`SELECT COUNT(*) FROM restore_points`) != 2 {
		t.Error("deleted restore points")
	}
	if count(`SELECT COUNT(*) FROM sso_seen`) != 1 {
		t.Error("directory cache")
	}
	if _, err := os.Stat(filepath.Join(dir, "application.log.3")); err == nil {
		t.Error("the 200 day old log must be removed after rotation")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "application.log.1")); string(b) != "current\n" {
		t.Errorf("current file not rotated: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "application.log.2")); string(b) != "old\n" {
		t.Errorf("recent rotated file removed: %q", b)
	}
	if count(`SELECT COUNT(*) FROM audit_events WHERE action = 'retention.cleanup'`) != 1 {
		t.Error("cleanup not audited")
	}

	// Idempotent: a second run removes nothing more.
	again := s.Run(ctx, now, audit.Actor{})
	for k, v := range again.Removed {
		if v != 0 && k != ApplicationLog {
			t.Errorf("second run removed %d from %s", v, k)
		}
	}

	// Permanent: nothing is removed.
	raw, _ := json.Marshal(settings.Retention{})
	if _, err := st.UpdateSection(ctx, "retention", raw); err != nil {
		t.Fatal(err)
	}
	before := count(`SELECT COUNT(*) FROM audit_events`)
	perm := s.Run(ctx, now.Add(5000*24*time.Hour), audit.Actor{})
	for k, v := range perm.Removed {
		if v != 0 {
			t.Errorf("permanent retention removed %d from %s", v, k)
		}
	}
	if count(`SELECT COUNT(*) FROM audit_events`) != before {
		t.Error("audit events removed despite permanent retention")
	}
}

func TestLegacyExportLifetime(t *testing.T) {
	ctx := context.Background()
	db := testutil.DB(t)
	if _, err := db.ExecContext(ctx, `INSERT INTO settings (key, value_json, updated_at) VALUES ('storage', '{"warning_free_percent":15,"critical_free_percent":5,"export_ttl_hours":72}', 'x')`); err != nil {
		t.Fatal(err)
	}
	st, err := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Get().Retention; got.ExportHours != 72 || got.AuditDays != 365 || got.ApplicationLogDays != 90 {
		t.Fatalf("retention: %+v", got)
	}
}

func TestFirstDelayAndStoredFlag(t *testing.T) {
	ctx := context.Background()
	db := testutil.DB(t)
	st, _ := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	if st.RetentionStored() || FirstDelay(st.RetentionStored()) != 24*time.Hour {
		t.Fatal("unconfirmed defaults must delay the first cleanup by a day")
	}
	raw, _ := json.Marshal(settings.Defaults("UTC").Retention)
	if _, err := st.UpdateSection(ctx, "retention", raw); err != nil {
		t.Fatal(err)
	}
	if !st.RetentionStored() || FirstDelay(true) != 2*time.Minute {
		t.Fatal("saved retention must start the cleanup shortly after the start")
	}
	again, _ := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	if !again.RetentionStored() {
		t.Fatal("stored flag lost after restart")
	}
}
