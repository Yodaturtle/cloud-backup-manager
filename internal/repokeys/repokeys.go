// Package repokeys manages the per-job data encryption keys of the
// repository. Keys are random 256-bit values wrapped with the
// application master key; losing the master key makes the repository
// unreadable.
package repokeys

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"
)

// Store keeps wrapped keys and caches unwrapped ones in memory.
type Store struct {
	db    *sql.DB
	box   *cryptobox.Box
	mu    sync.Mutex
	cache map[string][]byte
}

// New creates a key store.
func New(db *sql.DB, box *cryptobox.Box) *Store {
	return &Store{db: db, box: box, cache: map[string][]byte{}}
}

func wrapContext(job string) string { return "repository-key:" + job }

// JobKey returns the key of a job or nil if the job is not encrypted.
func (s *Store) JobKey(job string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.cache[job]; ok {
		return k, nil
	}
	var wrapped string
	err := s.db.QueryRow(`SELECT wrapped_key FROM job_keys WHERE job_id = ?`, job).Scan(&wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(wrapped)
	if err != nil {
		return nil, err
	}
	key, err := s.box.Open(raw, wrapContext(job))
	if err != nil {
		return nil, errors.New("the repository key cannot be unwrapped with this master key")
	}
	s.cache[job] = key
	return key, nil
}

// Create generates a key for the job if it has none and returns it.
func (s *Store) Create(ctx context.Context, job string) ([]byte, error) {
	if k, err := s.JobKey(job); err != nil || k != nil {
		return k, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	wrapped := hex.EncodeToString(s.box.Seal(key, wrapContext(job)))
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO job_keys (job_id, wrapped_key, created_at) VALUES (?, ?, ?)`,
		job, wrapped, dbtime.Now()); err != nil {
		return nil, err
	}
	s.mu.Lock()
	delete(s.cache, job)
	s.mu.Unlock()
	return s.JobKey(job)
}

// Delete removes the key (only together with the job's data).
func (s *Store) Delete(ctx context.Context, job string) error {
	s.mu.Lock()
	delete(s.cache, job)
	s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `DELETE FROM job_keys WHERE job_id = ?`, job)
	return err
}

// Has reports whether a job has a key.
func (s *Store) Has(ctx context.Context, job string) bool {
	var n int
	s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_keys WHERE job_id = ?`, job).Scan(&n)
	return n > 0
}
