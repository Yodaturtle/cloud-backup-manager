package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
)

// SessionCookieName is the name of the session cookie. The __Host- prefix
// forces Secure, Path=/ and no Domain attribute in browsers.
const (
	SessionCookieName         = "__Host-cbm_session"
	InsecureSessionCookieName = "cbm_session"
)

// ErrNoSession means the token is unknown, expired or idle.
var ErrNoSession = errors.New("no valid session")

// Session is an authenticated web session.
type Session struct {
	ID         string
	UserID     string
	CSRFToken  string
	AuthMethod string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	StepUpAt   *time.Time
}

// SessionPolicy defines session lifetimes.
type SessionPolicy struct {
	Idle     time.Duration
	Absolute time.Duration
}

// SessionStore persists sessions. Only a SHA-256 hash of the token is stored,
// so a database leak does not expose usable session tokens.
type SessionStore struct{ db *sql.DB }

// NewSessionStore creates a session store.
func NewSessionStore(db *sql.DB) *SessionStore { return &SessionStore{db: db} }

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("auth: random source failure: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// Create starts a new session and returns the raw token for the cookie.
func (s *SessionStore) Create(ctx context.Context, userID, method, ip, userAgent string, p SessionPolicy) (string, *Session, error) {
	return createSession(ctx, s.db, userID, method, ip, userAgent, p)
}

// CreateTx is Create within an existing transaction.
func (s *SessionStore) CreateTx(ctx context.Context, tx *sql.Tx, userID, method, ip, userAgent string, p SessionPolicy) (string, *Session, error) {
	return createSession(ctx, tx, userID, method, ip, userAgent, p)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func createSession(ctx context.Context, q execer, userID, method, ip, userAgent string, p SessionPolicy) (string, *Session, error) {
	token := randomToken(32)
	now := time.Now().UTC()
	sess := &Session{ID: ids.New(), UserID: userID, CSRFToken: randomToken(32), AuthMethod: method,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(p.Absolute)}
	if len(userAgent) > 300 {
		userAgent = userAgent[:300]
	}
	_, err := q.ExecContext(ctx, `INSERT INTO web_sessions (id, token_hash, user_id, csrf_token, auth_method, created_at,
		last_seen_at, expires_at, source_ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, hashToken(token), userID, sess.CSRFToken, method, dbtime.Format(now), dbtime.Format(now),
		dbtime.Format(sess.ExpiresAt), ip, userAgent)
	if err != nil {
		return "", nil, err
	}
	return token, sess, nil
}

// Lookup validates a token against idle and absolute timeouts and refreshes
// the idle timer (at most once per minute to limit write load).
func (s *SessionStore) Lookup(ctx context.Context, token string, p SessionPolicy) (*Session, error) {
	if token == "" || len(token) > 200 {
		return nil, ErrNoSession
	}
	var sess Session
	var created, lastSeen, expires string
	var stepUp sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT s.id, s.user_id, s.csrf_token, s.auth_method, s.created_at, s.last_seen_at,
		s.expires_at, s.step_up_at FROM web_sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? AND u.enabled = 1`, hashToken(token)).
		Scan(&sess.ID, &sess.UserID, &sess.CSRFToken, &sess.AuthMethod, &created, &lastSeen, &expires, &stepUp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	sess.CreatedAt, sess.LastSeenAt, sess.ExpiresAt = dbtime.Parse(created), dbtime.Parse(lastSeen), dbtime.Parse(expires)
	sess.StepUpAt = dbtime.ParseNull(stepUp)
	now := time.Now().UTC()
	// Absolute timeout is evaluated from creation using the current policy
	// so that tightening the policy takes effect immediately.
	if now.After(sess.ExpiresAt) || now.After(sess.CreatedAt.Add(p.Absolute)) || now.After(sess.LastSeenAt.Add(p.Idle)) {
		s.Delete(ctx, sess.ID)
		return nil, ErrNoSession
	}
	if now.Sub(sess.LastSeenAt) > time.Minute {
		if _, err := s.db.ExecContext(ctx, `UPDATE web_sessions SET last_seen_at = ? WHERE id = ?`, dbtime.Format(now), sess.ID); err == nil {
			sess.LastSeenAt = now
		}
	}
	return &sess, nil
}

// MarkStepUp records a fresh re-authentication.
func (s *SessionStore) MarkStepUp(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE web_sessions SET step_up_at = ? WHERE id = ?`, dbtime.Now(), sessionID)
	return err
}

// Delete ends a session.
func (s *SessionStore) Delete(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE id = ?`, id)
	return err
}

// DeleteForUser ends all sessions of a user except keepID (may be empty).
func (s *SessionStore) DeleteForUser(ctx context.Context, userID, keepID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id = ? AND id <> ?`, userID, keepID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Cleanup removes expired sessions.
func (s *SessionStore) Cleanup(ctx context.Context, p SessionPolicy) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE expires_at < ? OR last_seen_at < ? OR created_at < ?`,
		dbtime.Format(now), dbtime.Format(now.Add(-p.Idle)), dbtime.Format(now.Add(-p.Absolute)))
	return err
}

// OIDCState is what a single sign-on session keeps about the provider.
type OIDCState struct {
	SID        string
	RefreshEnc string
	IDTokenEnc string
	CheckedAt  *time.Time
}

// SetOIDC stores the provider session of a session.
func (s *SessionStore) SetOIDC(ctx context.Context, sessionID string, st OIDCState) error {
	_, err := s.db.ExecContext(ctx, `UPDATE web_sessions SET oidc_sid = ?, oidc_refresh_enc = ?, oidc_id_token_enc = ?, oidc_checked_at = ? WHERE id = ?`,
		nullIfEmpty(st.SID), st.RefreshEnc, st.IDTokenEnc, dbtime.Now(), sessionID)
	return err
}

// GetOIDC loads the provider session of a session.
func (s *SessionStore) GetOIDC(ctx context.Context, sessionID string) (OIDCState, error) {
	var st OIDCState
	var sid, ref, idt, checked sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT oidc_sid, oidc_refresh_enc, oidc_id_token_enc, oidc_checked_at FROM web_sessions WHERE id = ?`, sessionID).
		Scan(&sid, &ref, &idt, &checked)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrNoSession
	}
	st.SID, st.RefreshEnc, st.IDTokenEnc, st.CheckedAt = sid.String, ref.String, idt.String, dbtime.ParseNull(checked)
	return st, err
}

// DeleteByOIDCSID ends the sessions belonging to a provider session.
func (s *SessionStore) DeleteByOIDCSID(ctx context.Context, sid string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE oidc_sid = ?`, sid)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func nullIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// SetOIDCCheckedAt sets the time of the last check at the provider.
func (s *SessionStore) SetOIDCCheckedAt(ctx context.Context, sessionID string, t time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE web_sessions SET oidc_checked_at = ? WHERE id = ?`, dbtime.Format(t.UTC()), sessionID)
	return err
}

// UsersByOIDCSID lists the users with sessions of a provider session.
func (s *SessionStore) UsersByOIDCSID(ctx context.Context, sid string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT user_id FROM web_sessions WHERE oidc_sid = ?`, sid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ByID loads a session without timeout handling (re-authentication of an
// existing session).
func (s *SessionStore) ByID(ctx context.Context, id string) (*Session, error) {
	var sess Session
	var created, lastSeen, expires string
	var stepUp sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT id, user_id, csrf_token, auth_method, created_at, last_seen_at, expires_at, step_up_at
		FROM web_sessions WHERE id = ?`, id).Scan(&sess.ID, &sess.UserID, &sess.CSRFToken, &sess.AuthMethod, &created, &lastSeen, &expires, &stepUp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	sess.CreatedAt, sess.LastSeenAt, sess.ExpiresAt = dbtime.Parse(created), dbtime.Parse(lastSeen), dbtime.Parse(expires)
	sess.StepUpAt = dbtime.ParseNull(stepUp)
	if time.Now().After(sess.ExpiresAt) {
		return nil, ErrNoSession
	}
	return &sess, nil
}
