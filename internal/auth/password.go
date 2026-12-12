// Package auth implements password hashing, web sessions, brute-force
// throttling, recovery codes and passkeys.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2Params controls hashing cost. Variables so that tests can reduce
// cost; production code must not change them.
type Argon2Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
}

// DefaultArgon2 follows current OWASP guidance while staying usable on
// small hosts (64 MiB, 3 iterations).
var DefaultArgon2 = Argon2Params{MemoryKiB: 64 * 1024, Time: 3, Threads: 2}

// MaxPasswordBytes prevents denial of service through huge inputs. Longer
// passwords are rejected, never truncated.
const MaxPasswordBytes = 1024

// ErrPasswordPolicy describes a policy violation.
type ErrPasswordPolicy struct{ Reason string }

func (e *ErrPasswordPolicy) Error() string { return e.Reason }

// CheckPasswordPolicy validates a new password.
func CheckPasswordPolicy(password, username string, minLength int) error {
	if !utf8.ValidString(password) {
		return &ErrPasswordPolicy{"password must be valid UTF-8"}
	}
	if len(password) > MaxPasswordBytes {
		return &ErrPasswordPolicy{fmt.Sprintf("password must not exceed %d bytes", MaxPasswordBytes)}
	}
	if utf8.RuneCountInString(password) < minLength {
		return &ErrPasswordPolicy{fmt.Sprintf("password must be at least %d characters long", minLength)}
	}
	if username != "" && strings.EqualFold(password, username) {
		return &ErrPasswordPolicy{"password must not equal the username"}
	}
	return nil
}

// HashPassword returns a PHC formatted Argon2id hash.
func HashPassword(password string) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", errors.New("password too long")
	}
	p := DefaultArgon2
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, 32)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.MemoryKiB, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks password against a PHC Argon2id hash in constant time.
func VerifyPassword(password, encoded string) bool {
	if len(password) > MaxPasswordBytes {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

var dummyHash string

// VerifyDummy performs a hash computation with the same cost as a real
// verification. Used for unknown usernames to prevent user enumeration
// through response timing.
func VerifyDummy(password string) {
	if dummyHash == "" {
		dummyHash, _ = HashPassword("dummy-password-for-timing")
	}
	VerifyPassword(password, dummyHash)
}
