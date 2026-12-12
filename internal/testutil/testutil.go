// Package testutil contains helpers shared by package tests.
package testutil

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/database"
)

// FastArgon2 lowers the Argon2 cost for tests. Production parameters are
// covered by a dedicated test in the auth package.
func FastArgon2(t testing.TB) {
	old := auth.DefaultArgon2
	auth.DefaultArgon2 = auth.Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1}
	t.Cleanup(func() { auth.DefaultArgon2 = old })
}

// DB opens a migrated database in a temporary directory.
func DB(t testing.TB) *sql.DB {
	t.Helper()
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := database.Migrate(context.Background(), db, filepath.Join(dir, "backups")); err != nil {
		t.Fatal(err)
	}
	return db
}

// Box returns a cryptobox with a fixed test key.
func Box(t testing.TB) *cryptobox.Box {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	b, err := cryptobox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
