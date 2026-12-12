package database

import (
	"context"
	"path/filepath"
	"testing"
)

// The rebuild of backup_jobs must keep dependent rows (runs, sources,
// restore points) – foreign keys are off only during that migration.
func TestRebuildKeepsDependentRows(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)`)
	all, _ := loadMigrations()
	for _, m := range all {
		if m.version >= 7 {
			break
		}
		if err := apply(ctx, db, m); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string, args ...any) {
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO servers (id, name, host, ssh_port, username, auth_type, created_at, updated_at)
		VALUES ('s1', 'srv', 'h', 22, 'u', 'password', 'now', 'now')`)
	exec(`INSERT INTO backup_jobs (id, server_id, name, created_at, updated_at) VALUES ('j1', 's1', 'job', 'now', 'now')`)
	exec(`INSERT INTO backup_runs (id, job_id, trigger, status, current_phase, created_at, updated_at) VALUES ('r1', 'j1', 'manual', 'completed', 'completed', 'now', 'now')`)
	if err := apply(ctx, db, all[6]); err != nil {
		t.Fatal(err)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM backup_runs WHERE job_id = 'j1'`).Scan(&n)
	if n != 1 {
		t.Fatal("runs lost during the rebuild")
	}
	exec(`UPDATE backup_jobs SET schedule_type = 'custom' WHERE id = 'j1'`)
	// Foreign keys are enforced again afterwards.
	if _, err := db.ExecContext(ctx, `INSERT INTO backup_runs (id, job_id, trigger, status, current_phase, created_at, updated_at)
		VALUES ('r2', 'missing', 'manual', 'queued', 'queued', 'now', 'now')`); err == nil {
		t.Fatal("foreign keys not enforced after the migration")
	}
}

// Migration 0011 rebuilds web_sessions: existing sessions survive, the new
// sign-in method is accepted and deleting a user still removes its sessions.
func TestSingleSignOnMigrationKeepsSessions(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)`)
	all, _ := loadMigrations()
	var last migration
	for _, m := range all {
		if m.version >= 11 {
			last = m
			break
		}
		if err := apply(ctx, db, m); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string) {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, username, display_name, password_hash, role, created_at, updated_at) VALUES ('u1', 'a', 'A', 'h', 'administrator', 'now', 'now')`)
	exec(`INSERT INTO web_sessions (id, token_hash, user_id, csrf_token, auth_method, created_at, last_seen_at, expires_at)
		VALUES ('s1', x'01', 'u1', 'c', 'password', 'now', 'now', 'later')`)
	if err := apply(ctx, db, last); err != nil {
		t.Fatal(err)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM web_sessions WHERE user_id = 'u1'`).Scan(&n)
	if n != 1 {
		t.Fatal("session lost")
	}
	exec(`INSERT INTO web_sessions (id, token_hash, user_id, csrf_token, auth_method, created_at, last_seen_at, expires_at, oidc_sid)
		VALUES ('s2', x'02', 'u1', 'c', 'oidc', 'now', 'now', 'later', 'sid')`)
	exec(`DELETE FROM users WHERE id = 'u1'`)
	db.QueryRow(`SELECT COUNT(*) FROM web_sessions`).Scan(&n)
	if n != 0 {
		t.Fatal("sessions not removed with the user")
	}
}
