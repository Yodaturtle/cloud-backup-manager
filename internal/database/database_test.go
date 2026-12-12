package database

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateIdempotentAndBackup(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	v1, err := Migrate(ctx, db, filepath.Join(dir, "b"))
	if err != nil || v1 < 1 {
		t.Fatalf("migrate: %d %v", v1, err)
	}
	v2, err := Migrate(ctx, db, filepath.Join(dir, "b"))
	if err != nil || v2 != v1 {
		t.Fatalf("second migrate: %d %v", v2, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "b")); len(entries) != 0 {
		t.Fatal("backup created without pending migrations")
	}
	var fk int
	db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk)
	if fk != 1 {
		t.Fatal("foreign keys disabled")
	}
	// Simulate a pending migration: the backup must be written first.
	db.Exec(`DELETE FROM schema_migrations WHERE version = 1`)
	db.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES (0, 'marker', 'x')`)
	if _, err := Migrate(ctx, db, filepath.Join(dir, "b")); err == nil {
		t.Fatal("re-applying an existing schema must fail")
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "b")); len(entries) != 1 {
		t.Fatalf("expected one pre-migration backup, got %d", len(entries))
	}
}
