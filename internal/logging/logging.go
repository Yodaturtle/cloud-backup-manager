// Package logging provides structured JSON logging with central redaction of
// sensitive fields.
package logging

import (
	"io"
	"log/slog"
	"regexp"
	"strings"
)

// sensitiveKeyParts: any attribute whose key contains one of these fragments
// is redacted regardless of its value.
var sensitiveKeyParts = []string{
	"password", "passphrase", "private_key", "privatekey", "secret", "token",
	"authorization", "cookie", "credential", "recovery_code", "master_key",
}

var pemBlock = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----`)

const redacted = "[REDACTED]"

// IsSensitiveKey reports whether a field name must never be logged in clear.
func IsSensitiveKey(key string) bool {
	k := strings.ToLower(key)
	for _, p := range sensitiveKeyParts {
		if strings.Contains(k, p) {
			return true
		}
	}
	return false
}

// RedactString masks PEM encoded key material inside free text such as
// error messages from third party libraries.
func RedactString(s string) string {
	return pemBlock.ReplaceAllString(s, redacted)
}

// New creates a JSON logger writing to w at the given level.
func New(w io.Writer, level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl, ReplaceAttr: replaceAttr})
	return slog.New(h)
}

func replaceAttr(_ []string, a slog.Attr) slog.Attr {
	if IsSensitiveKey(a.Key) {
		return slog.String(a.Key, redacted)
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Sanitize(a.Value.String()))
	case slog.KindAny:
		if err, ok := a.Value.Any().(error); ok {
			return slog.String(a.Key, Sanitize(err.Error()))
		}
	}
	return a
}

// Sanitize removes key material and control characters so that attacker
// controlled strings (for example file names) cannot forge log lines.
func Sanitize(s string) string {
	s = RedactString(s)
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
