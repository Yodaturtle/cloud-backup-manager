package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"cloudbackupmanager/internal/dbtime"
)

// ThrottlePolicy limits failed logins. Counters are kept per source IP and
// per (source IP, username) pair. Locking by username alone would let an
// attacker lock out administrators from anywhere.
type ThrottlePolicy struct {
	MaxFailures int
	Window      time.Duration
}

// Throttle persists failed login counters.
type Throttle struct{ db *sql.DB }

// NewThrottle creates a throttle.
func NewThrottle(db *sql.DB) *Throttle { return &Throttle{db: db} }

// ipFactor multiplies the per-pair limit for the per-IP counter.
const ipFactor = 5

func pairKey(ip, username string) string { return "pair:" + ip + "|" + strings.ToLower(username) }
func ipKey(ip string) string             { return "ip:" + ip }

// Allowed reports whether a login attempt may proceed and, if not, until
// when it is blocked.
func (t *Throttle) Allowed(ctx context.Context, ip, username string) (bool, time.Time, error) {
	now := time.Now().UTC()
	for _, key := range []string{pairKey(ip, username), ipKey(ip)} {
		var locked sql.NullString
		err := t.db.QueryRowContext(ctx, `SELECT locked_until FROM login_throttle WHERE throttle_key = ?`, key).Scan(&locked)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, time.Time{}, err
		}
		if until := dbtime.ParseNull(locked); until != nil && until.After(now) {
			return false, *until, nil
		}
	}
	return true, time.Time{}, nil
}

// Fail records a failed attempt.
func (t *Throttle) Fail(ctx context.Context, ip, username string, p ThrottlePolicy) error {
	if err := t.bump(ctx, pairKey(ip, username), p.MaxFailures, p.Window); err != nil {
		return err
	}
	return t.bump(ctx, ipKey(ip), p.MaxFailures*ipFactor, p.Window)
}

func (t *Throttle) bump(ctx context.Context, key string, max int, window time.Duration) error {
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	var failures int
	var start string
	err = tx.QueryRowContext(ctx, `SELECT failures, window_start FROM login_throttle WHERE throttle_key = ?`, key).Scan(&failures, &start)
	switch {
	case errors.Is(err, sql.ErrNoRows) || (err == nil && now.Sub(dbtime.Parse(start)) > window):
		failures, start = 1, dbtime.Format(now)
	case err != nil:
		return err
	default:
		failures++
	}
	var locked sql.NullString
	if failures >= max {
		locked = sql.NullString{String: dbtime.Format(now.Add(window)), Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO login_throttle(throttle_key, failures, window_start, locked_until)
		VALUES (?, ?, ?, ?) ON CONFLICT(throttle_key) DO UPDATE SET failures = excluded.failures,
		window_start = excluded.window_start, locked_until = excluded.locked_until`, key, failures, start, locked); err != nil {
		return err
	}
	return tx.Commit()
}

// Succeed resets the pair counter. The IP counter is intentionally kept so
// that one valid account cannot be used to reset limits for guessing others.
func (t *Throttle) Succeed(ctx context.Context, ip, username string) error {
	_, err := t.db.ExecContext(ctx, `DELETE FROM login_throttle WHERE throttle_key = ?`, pairKey(ip, username))
	return err
}

// Cleanup removes stale counters.
func (t *Throttle) Cleanup(ctx context.Context, window time.Duration) error {
	cutoff := dbtime.Format(time.Now().Add(-2 * window))
	_, err := t.db.ExecContext(ctx, `DELETE FROM login_throttle WHERE window_start < ? AND (locked_until IS NULL OR locked_until < ?)`,
		cutoff, dbtime.Now())
	return err
}
