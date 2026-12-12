package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"strings"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
)

// RecoveryCodeCount is the number of codes issued per generation.
const RecoveryCodeCount = 10

// Alphabet without ambiguous characters (0/O, 1/I/L). 32 symbols = 5 bits.
const recoveryAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// RecoveryCodes issues and redeems one-time recovery codes. Only keyed
// hashes are stored; codes have 80 bits of entropy, so a keyed SHA-256 is
// sufficient and avoids ten Argon2 computations per attempt.
type RecoveryCodes struct {
	db  *sql.DB
	box *cryptobox.Box
}

// NewRecoveryCodes creates a recovery code service.
func NewRecoveryCodes(db *sql.DB, box *cryptobox.Box) *RecoveryCodes {
	return &RecoveryCodes{db: db, box: box}
}

// NormalizeRecoveryCode removes separators and whitespace and uppercases.
func NormalizeRecoveryCode(code string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '-' || r == ' ' || r == '\t':
			return -1
		case r >= 'a' && r <= 'z':
			return r - 32
		}
		return r
	}, code)
}

func generateCode() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("auth: random source failure: " + err.Error())
	}
	var sb strings.Builder
	for i, v := range b {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(recoveryAlphabet[int(v)%len(recoveryAlphabet)])
	}
	return sb.String()
}

func (r *RecoveryCodes) hash(userID, code string) []byte {
	return r.box.MAC("recovery-code:"+userID, []byte(NormalizeRecoveryCode(code)))
}

// Regenerate replaces all codes of a user and returns the new plaintext
// codes. They are shown once and never stored in clear.
func (r *RecoveryCodes) Regenerate(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, userID string) ([]string, error) {
	if q == nil {
		q = r.db
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return nil, err
	}
	codes := make([]string, 0, RecoveryCodeCount)
	now := dbtime.Now()
	for len(codes) < RecoveryCodeCount {
		c := generateCode()
		if _, err := q.ExecContext(ctx, `INSERT INTO recovery_codes(id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)`,
			ids.New(), userID, r.hash(userID, c), now); err != nil {
			return nil, err
		}
		codes = append(codes, c)
	}
	return codes, nil
}

// Redeem consumes a code. The conditional update makes concurrent use of the
// same code impossible.
func (r *RecoveryCodes) Redeem(ctx context.Context, userID, code string) (bool, error) {
	if len(code) > 64 {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
		dbtime.Now(), userID, r.hash(userID, code))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Remaining returns the number of unused codes.
func (r *RecoveryCodes) Remaining(ctx context.Context, userID string) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}
