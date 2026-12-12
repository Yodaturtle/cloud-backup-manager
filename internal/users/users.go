// Package users manages local user accounts.
package users

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"cloudbackupmanager/internal/dbtime"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Roles.
const (
	RoleAdministrator = "administrator"
	RoleOperator      = "operator"
	RoleViewer        = "viewer"
)

var (
	ErrNotFound      = errors.New("user not found")
	ErrUsernameTaken = errors.New("username already exists")
	ErrLastAdmin     = errors.New("the last enabled administrator cannot be removed, disabled or demoted")
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool {
	return r == RoleAdministrator || r == RoleOperator || r == RoleViewer
}

// ValidateUsername checks the allowed username format.
func ValidateUsername(u string) error {
	if !usernamePattern.MatchString(u) {
		return errors.New("3-64 characters: letters, digits, dot, underscore, hyphen; must start with a letter or digit")
	}
	return nil
}

// ValidateDisplayName checks display name constraints.
func ValidateDisplayName(n string) error {
	n = strings.TrimSpace(n)
	if n == "" || len([]rune(n)) > 100 {
		return errors.New("required, at most 100 characters")
	}
	return nil
}

// User is a local account.
type User struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	PasswordHash       string     `json:"-"`
	Role               string     `json:"role"`
	Enabled            bool       `json:"enabled"`
	Theme              string     `json:"theme"`
	Language           string     `json:"language"`
	MustChangePassword bool       `json:"must_change_password"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastLoginAt        *time.Time `json:"last_login_at"`
	PasskeyCount       int        `json:"passkey_count"`
	// Email is used to link a local account at the first sign-in through
	// the identity provider; for linked accounts it comes from there.
	Email string `json:"email"`
	// Emergency marks the emergency administrator: local sign-in only,
	// never linked to an identity provider.
	Emergency bool `json:"emergency"`
	// OIDCSubject links the account to the identity provider (provider
	// ProviderID); name, e-mail and role are then managed there.
	OIDCSubject string `json:"-"`
	SSO         bool   `json:"sso"`
	// OrphanedSince is set for accounts of the identity provider that were
	// deleted there or no longer match a rule (OrphanReason deleted or
	// no_mapping); they have no access.
	OrphanedSince *time.Time `json:"orphaned_since"`
	OrphanReason  string     `json:"orphan_reason,omitempty"`
}

// Reasons of an orphaned account.
const (
	OrphanDeleted   = "deleted"
	OrphanNoMapping = "no_mapping"
)

// ProviderID identifies the configured identity provider in identity_links.
const ProviderID = "default"

// ErrLastEmergency is returned when the last emergency administrator would
// be removed, disabled, demoted or linked.
var ErrLastEmergency = errors.New("the emergency administrator must stay a local, enabled administrator")

// Querier is satisfied by *sql.DB and *sql.Tx.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store provides persistence for users.
type Store struct{ db *sql.DB }

// NewStore creates a store.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// DB exposes the underlying database for transactional callers.
func (s *Store) DB() *sql.DB { return s.db }

const selectCols = `u.id, u.username, u.display_name, u.password_hash, u.role, u.enabled, u.theme, u.language,
	u.must_change_password, u.created_at, u.updated_at, u.last_login_at,
	(SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id), u.email, u.emergency,
	COALESCE((SELECT l.subject FROM identity_links l WHERE l.user_id = u.id AND l.provider_id = '` + ProviderID + `'), ''),
	u.orphaned_since, u.orphan_reason`

func scan(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var created, updated string
	var last, orphaned sql.NullString
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Role, &u.Enabled, &u.Theme,
		&u.Language, &u.MustChangePassword, &created, &updated, &last, &u.PasskeyCount, &u.Email, &u.Emergency, &u.OIDCSubject,
		&orphaned, &u.OrphanReason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.CreatedAt, u.UpdatedAt, u.LastLoginAt = dbtime.Parse(created), dbtime.Parse(updated), dbtime.ParseNull(last)
	u.OrphanedSince = dbtime.ParseNull(orphaned)
	u.SSO = u.OIDCSubject != ""
	return &u, nil
}

// Insert creates a user using q (database or transaction) and, with
// OIDCSubject set, its link to the identity provider.
func Insert(ctx context.Context, q Querier, u *User) error {
	now := dbtime.Now()
	_, err := q.ExecContext(ctx, `INSERT INTO users (id, username, display_name, password_hash, role, enabled, theme,
		language, must_change_password, created_at, updated_at, email, emergency) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, strings.TrimSpace(u.DisplayName), u.PasswordHash, u.Role, u.Enabled, orDefault(u.Theme, "dark"),
		u.Language, u.MustChangePassword, now, now, strings.TrimSpace(u.Email), u.Emergency)
	if isUniqueViolation(err) {
		return ErrUsernameTaken
	}
	if err != nil || u.OIDCSubject == "" {
		return err
	}
	_, err = q.ExecContext(ctx, `INSERT INTO identity_links (provider_id, subject, user_id, created_at) VALUES (?, ?, ?, ?)`,
		ProviderID, u.OIDCSubject, u.ID, now)
	if isUniqueViolation(err) {
		return ErrSubjectLinked
	}
	return err
}

// ErrSubjectLinked means the provider subject is linked to another account.
var ErrSubjectLinked = errors.New("the identity is already linked to another account")

func nullIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// GetByOIDC loads the account linked to an identity provider subject.
func (s *Store) GetByOIDC(ctx context.Context, provider, subject string) (*User, error) {
	return scan(s.db.QueryRowContext(ctx, `SELECT `+selectCols+` FROM users u JOIN identity_links l ON l.user_id = u.id
		WHERE l.provider_id = ? AND l.subject = ?`, provider, subject))
}

// LinkCandidatesByEmail returns the local accounts (not linked, not the
// emergency administrator) with the e-mail address (case-insensitive).
func (s *Store) LinkCandidatesByEmail(ctx context.Context, email string) ([]*User, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+selectCols+` FROM users u WHERE lower(u.email) = lower(?) AND u.emergency = 0
		AND NOT EXISTS (SELECT 1 FROM identity_links l WHERE l.user_id = u.id)`, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// LinkOIDC links a local account to an identity provider subject. Its
// password, passkeys and recovery codes are removed: the account signs in
// only through the provider from now on. The emergency administrator and
// already linked accounts are never linked.
func (s *Store) LinkOIDC(ctx context.Context, id, provider, subject string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var emergency, linked bool
	err = tx.QueryRowContext(ctx, `SELECT emergency, EXISTS (SELECT 1 FROM identity_links l WHERE l.user_id = users.id) FROM users WHERE id = ?`, id).
		Scan(&emergency, &linked)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if emergency {
		return ErrLastEmergency
	}
	if linked {
		return ErrSubjectLinked
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO identity_links (provider_id, subject, user_id, created_at) VALUES (?, ?, ?, ?)`,
		provider, subject, id, dbtime.Now()); err != nil {
		if isUniqueViolation(err) {
			return ErrSubjectLinked
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = '', must_change_password = 0, updated_at = ? WHERE id = ?`,
		dbtime.Now(), id); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM passkeys WHERE user_id = ?`, `DELETE FROM recovery_codes WHERE user_id = ?`} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SyncFromProvider applies display name and role from the identity
// provider. Demoting the last enabled administrator is refused.
func (s *Store) SyncFromProvider(ctx context.Context, id, displayName, email, role string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if role != RoleAdministrator {
		if err := guardLastAdmin(ctx, tx, id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET display_name = ?, email = ?, role = ?, updated_at = ?
		WHERE id = ? AND (display_name <> ? OR email <> ? OR role <> ?)`,
		displayName, email, role, dbtime.Now(), id, displayName, email, role); err != nil {
		return err
	}
	return tx.Commit()
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func isUniqueViolation(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		return se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || se.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY
	}
	return false
}

// Create inserts a user.
func (s *Store) Create(ctx context.Context, u *User) error { return Insert(ctx, s.db, u) }

// Get loads a user by id.
func (s *Store) Get(ctx context.Context, id string) (*User, error) {
	return scan(s.db.QueryRowContext(ctx, `SELECT `+selectCols+` FROM users u WHERE u.id = ?`, id))
}

// GetByUsername loads a user by case-insensitive username.
func (s *Store) GetByUsername(ctx context.Context, username string) (*User, error) {
	return scan(s.db.QueryRowContext(ctx, `SELECT `+selectCols+` FROM users u WHERE u.username = ?`, username))
}

// List returns all users ordered by username.
func (s *Store) List(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+selectCols+` FROM users u ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Count returns the total number of users.
func (s *Store) Count(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// Update changes profile and authorization attributes. Changing role or
// enabled state of the last enabled administrator is rejected atomically.
func (s *Store) Update(ctx context.Context, u *User) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if u.Role != RoleAdministrator || !u.Enabled {
		if err := guardLastAdmin(ctx, tx, u.ID); err != nil {
			return err
		}
		if err := guardEmergency(ctx, tx, u.ID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET display_name = ?, role = ?, enabled = ?, theme = ?, language = ?,
		must_change_password = ?, email = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(u.DisplayName), u.Role, u.Enabled, orDefault(u.Theme, "dark"), u.Language, u.MustChangePassword,
		strings.TrimSpace(u.Email), dbtime.Now(), u.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// guardEmergency fails if userID is the emergency administrator: it must
// stay an enabled, local administrator until another account takes over.
func guardEmergency(ctx context.Context, q Querier, userID string) error {
	var emergency bool
	if err := q.QueryRowContext(ctx, `SELECT emergency FROM users WHERE id = ?`, userID).Scan(&emergency); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if emergency {
		return ErrLastEmergency
	}
	return nil
}

// SetEmergency makes a local, enabled administrator the emergency
// administrator; the flag moves from the previous one.
func (s *Store) SetEmergency(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var ok bool
	err = tx.QueryRowContext(ctx, `SELECT role = 'administrator' AND enabled = 1 AND NOT EXISTS
		(SELECT 1 FROM identity_links l WHERE l.user_id = users.id) FROM users WHERE id = ?`, id).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotEligible
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET emergency = (id = ?), updated_at = ? WHERE emergency = 1 OR id = ?`,
		id, dbtime.Now(), id); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrNotEligible: only local, enabled administrators can be the emergency
// administrator.
var ErrNotEligible = errors.New("only a local, enabled administrator can be the emergency administrator")

// guardLastAdmin fails if userID is currently the only enabled administrator.
func guardLastAdmin(ctx context.Context, q Querier, userID string) error {
	var isAdmin bool
	err := q.QueryRowContext(ctx, `SELECT role = 'administrator' AND enabled = 1 FROM users WHERE id = ?`, userID).Scan(&isAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil || !isAdmin {
		return err
	}
	var others int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'administrator' AND enabled = 1 AND id <> ?`, userID).Scan(&others); err != nil {
		return err
	}
	if others == 0 {
		return ErrLastAdmin
	}
	return nil
}

// SetPassword replaces the password hash.
func (s *Store) SetPassword(ctx context.Context, id, hash string, mustChange bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, must_change_password = ?, updated_at = ? WHERE id = ?`,
		hash, mustChange, dbtime.Now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchLogin records a successful login.
func (s *Store) TouchLogin(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, dbtime.Now(), id)
	return err
}

// Delete removes a user unless it is the last enabled administrator.
func (s *Store) Delete(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := guardLastAdmin(ctx, tx, id); err != nil {
		return err
	}
	if err := guardEmergency(ctx, tx, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// MarkOrphaned marks a linked account as orphaned. The start time is kept
// while the account stays orphaned; the reason follows the latest finding.
// It reports whether the account was not orphaned before.
func (s *Store) MarkOrphaned(ctx context.Context, id, reason string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET orphaned_since = ?, orphan_reason = ? WHERE id = ? AND orphaned_since IS NULL
		AND EXISTS (SELECT 1 FROM identity_links l WHERE l.user_id = users.id)`, dbtime.Now(), reason, id)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return true, nil
	}
	_, err = s.db.ExecContext(ctx, `UPDATE users SET orphan_reason = ? WHERE id = ? AND orphaned_since IS NOT NULL`, reason, id)
	return false, err
}

// ClearOrphaned ends the orphaned state (account back in the directory or
// matching a rule again); the deletion period starts anew next time. It
// reports whether the account was orphaned.
func (s *Store) ClearOrphaned(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET orphaned_since = NULL, orphan_reason = '' WHERE id = ? AND orphaned_since IS NOT NULL`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListLinked returns all accounts linked to the identity provider.
func (s *Store) ListLinked(ctx context.Context) ([]*User, error) {
	return s.list(ctx, `SELECT `+selectCols+` FROM users u WHERE EXISTS (SELECT 1 FROM identity_links l WHERE l.user_id = u.id
		AND l.provider_id = '`+ProviderID+`') ORDER BY u.username`)
}

// ListOrphaned returns the orphaned accounts, longest orphaned first.
func (s *Store) ListOrphaned(ctx context.Context) ([]*User, error) {
	return s.list(ctx, `SELECT `+selectCols+` FROM users u WHERE u.orphaned_since IS NOT NULL ORDER BY u.orphaned_since, u.username`)
}

func (s *Store) list(ctx context.Context, q string, args ...any) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
