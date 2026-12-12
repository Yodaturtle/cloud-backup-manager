// Package transport manages the long-lived transport identity of this
// installation: the age/X25519 key pair to which remote servers encrypt
// their backup packages.
//
// The public half (recipient) is pinned inside every root-owned job
// definition installed on a server. backup-runner refuses to encrypt a
// package to any other recipient, so a compromised normal SSH user cannot
// use the runner to obtain backup data encrypted to a key of their own.
// The private half is stored sealed with the application master key and
// is only ever held in memory.
package transport

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"

	"filippo.io/age"
)

const (
	// Key is the settings row that holds the sealed identity.
	Key = "transport_identity"
	// Context binds the sealed value to its purpose.
	Context = "transport-identity"
)

type record struct {
	Sealed    string `json:"sealed"`
	Recipient string `json:"recipient"`
	CreatedAt string `json:"created_at"`
}

// DB is the subset of *sql.DB and *sql.Tx used here.
type DB interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Store loads or creates the identity and caches it in memory.
type Store struct {
	db  DB
	box *cryptobox.Box
	mu  sync.Mutex
	id  *age.X25519Identity
}

// New creates a store.
func New(db DB, box *cryptobox.Box) *Store { return &Store{db: db, box: box} }

// Identity returns the identity, creating it on first use.
func (s *Store) Identity(ctx context.Context) (*age.X25519Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.id != nil {
		return s.id, nil
	}
	id, err := load(ctx, s.db, s.box)
	if errors.Is(err, sql.ErrNoRows) {
		if err := create(ctx, s.db, s.box); err != nil {
			return nil, err
		}
		id, err = load(ctx, s.db, s.box)
	}
	if err != nil {
		return nil, err
	}
	s.id = id
	return id, nil
}

// Recipient returns the public key that job definitions must pin.
func (s *Store) Recipient(ctx context.Context) (string, error) {
	id, err := s.Identity(ctx)
	if err != nil {
		return "", err
	}
	return id.Recipient().String(), nil
}

func load(ctx context.Context, db DB, box *cryptobox.Box) (*age.X25519Identity, error) {
	var raw string
	if err := db.QueryRowContext(ctx, `SELECT value_json FROM settings WHERE key = ?`, Key).Scan(&raw); err != nil {
		return nil, err
	}
	var rec record
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, fmt.Errorf("transport identity record is damaged: %w", err)
	}
	ct, err := hex.DecodeString(rec.Sealed)
	if err != nil {
		return nil, errors.New("transport identity record is damaged")
	}
	pt, err := box.Open(ct, Context)
	if err != nil {
		return nil, errors.New("the transport identity cannot be unwrapped with this master key")
	}
	id, err := age.ParseX25519Identity(string(pt))
	cryptobox.Zero(pt)
	if err != nil {
		return nil, errors.New("transport identity is invalid")
	}
	if id.Recipient().String() != rec.Recipient {
		return nil, errors.New("transport identity does not match its recorded recipient")
	}
	return id, nil
}

func create(ctx context.Context, db DB, box *cryptobox.Box) error {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	secret := []byte(id.String())
	rec := record{Sealed: hex.EncodeToString(box.Seal(secret, Context)), Recipient: id.Recipient().String(), CreatedAt: dbtime.Now()}
	cryptobox.Zero(secret)
	raw, _ := json.Marshal(rec)
	// A concurrent creator wins; the caller re-reads afterwards.
	_, err = db.ExecContext(ctx, `INSERT INTO settings(key, value_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING`,
		Key, string(raw), dbtime.Now())
	return err
}

// Rewrap re-seals the identity for a new master key (master key rotation).
// It reports false when no identity exists yet.
func Rewrap(ctx context.Context, db DB, oldBox, newBox *cryptobox.Box) (bool, error) {
	var raw string
	err := db.QueryRowContext(ctx, `SELECT value_json FROM settings WHERE key = ?`, Key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var rec record
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return false, err
	}
	ct, err := hex.DecodeString(rec.Sealed)
	if err != nil {
		return false, err
	}
	pt, err := oldBox.Open(ct, Context)
	if err != nil {
		return false, errors.New("the transport identity cannot be decrypted with the current key")
	}
	rec.Sealed = hex.EncodeToString(newBox.Seal(pt, Context))
	cryptobox.Zero(pt)
	out, _ := json.Marshal(rec)
	_, err = db.ExecContext(ctx, `UPDATE settings SET value_json = ?, updated_at = ? WHERE key = ?`, string(out), dbtime.Now(), Key)
	return err == nil, err
}
