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
	// OIDCIssuer and OIDCSubject link the account to an identity provider;
	// name and role are then managed there.
	OIDCIssuer  string `json:"-"`
	OIDCSubject string `json:"-"`
	SSO         bool   `json:"sso"`
}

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
	(SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id), COALESCE(u.oidc_issuer, ''), COALESCE(u.oidc_subject, '')`

func scan(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var created, updated string
	var last sql.NullString
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Role, &u.Enabled, &u.Theme,
		&u.Language, &u.MustChangePassword, &created, &updated, &last, &u.PasskeyCount, &u.OIDCIssuer, &u.OIDCSubject); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.CreatedAt, u.UpdatedAt, u.LastLoginAt = dbtime.Parse(created), dbtime.Parse(updated), dbtime.ParseNull(last)
	u.SSO = u.OIDCSubject != ""
	return &u, nil
}

// Insert creates a user using q (database or transaction).
func Insert(ctx context.Context, q Querier, u *User) error {
	now := dbtime.Now()
	_, err := q.ExecContext(ctx, `INSERT INTO users (id, username, display_name, password_hash, role, enabled, theme,
		language, must_change_password, created_at, updated_at, oidc_issuer, oidc_subject) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, strings.TrimSpace(u.DisplayName), u.PasswordHash, u.Role, u.Enabled, orDefault(u.Theme, "dark"),
		u.Language, u.MustChangePassword, now, now, nullIfEmpty(u.OIDCIssuer), nullIfEmpty(u.OIDCSubject))
	if isUniqueViolation(err) {
		return ErrUsernameTaken
	}
	return err
}

func nullIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// GetByOIDC loads the account linked to an identity provider subject.
func (s *Store) GetByOIDC(ctx context.Context, issuer, subject string) (*User, error) {
	return scan(s.db.QueryRowContext(ctx, `SELECT `+selectCols+` FROM users u WHERE u.oidc_issuer = ? AND u.oidc_subject = ?`, issuer, subject))
}

// LinkOIDC links a local account to an identity provider subject. Its
// password, passkeys and recovery codes are removed: the account signs in
// only through the provider from now on.
func (s *Store) LinkOIDC(ctx context.Context, id, issuer, subject string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET oidc_issuer = ?, oidc_subject = ?, password_hash = '', must_change_password = 0,
		updated_at = ? WHERE id = ? AND oidc_subject IS NULL`, issuer, subject, dbtime.Now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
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
func (s *Store) SyncFromProvider(ctx context.Context, id, displayName, role string) error {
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
	if _, err := tx.ExecContext(ctx, `UPDATE users SET display_name = ?, role = ?, updated_at = ? WHERE id = ? AND (display_name <> ? OR role <> ?)`,
		displayName, role, dbtime.Now(), id, displayName, role); err != nil {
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
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET display_name = ?, role = ?, enabled = ?, theme = ?, language = ?,
		must_change_password = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(u.DisplayName), u.Role, u.Enabled, orDefault(u.Theme, "dark"), u.Language, u.MustChangePassword, dbtime.Now(), u.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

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
	res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}
