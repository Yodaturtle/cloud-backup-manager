// Package authlog writes an optional, line based sign-in log for external
// tools such as fail2ban. Each event is one line:
//
//	2026-01-01T12:00:00+01:00 auth_failed ip=203.0.113.5 user="alice" method=password reason=invalid_credentials
//
// The file is opened in append mode and reopened when it was moved or
// removed, so external log rotation works without signals.
package authlog

import (
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event names.
const (
	Success   = "auth_success"
	Failed    = "auth_failed"
	Throttled = "auth_throttled"
	BadToken  = "token_invalid"
)

// Logger appends sign-in events to one file. A nil Logger discards events.
type Logger struct {
	path string
	loc  *time.Location
	log  *slog.Logger
	now  func() time.Time

	mu     sync.Mutex
	f      *os.File
	warned bool
}

// Open prepares the log at path. An empty path disables the log and
// returns nil. The file itself is created at the first event.
func Open(path string, loc *time.Location, log *slog.Logger) *Logger {
	if path == "" {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}
	return &Logger{path: path, loc: loc, log: log, now: time.Now}
}

// Write records one event. fields are key/value pairs; keys and values are
// reduced to a safe character set, the user name is quoted and escaped so
// that no input can break or forge a line.
func (l *Logger) Write(event, ip, user string, fields ...string) {
	if l == nil {
		return
	}
	var b strings.Builder
	b.WriteString(l.now().In(l.loc).Format(time.RFC3339))
	b.WriteByte(' ')
	b.WriteString(token(event))
	b.WriteString(" ip=")
	if ip == "" {
		ip = "-"
	}
	b.WriteString(token(ip))
	b.WriteString(" user=")
	b.WriteString(quote(user))
	for i := 0; i+1 < len(fields); i += 2 {
		b.WriteByte(' ')
		b.WriteString(token(fields[i]))
		b.WriteByte('=')
		b.WriteString(token(fields[i+1]))
	}
	b.WriteByte('\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.ensureOpen(); err != nil {
		l.fail(err)
		return
	}
	if _, err := l.f.WriteString(b.String()); err != nil {
		l.f.Close()
		l.f = nil
		l.fail(err)
	}
}

// Close releases the file.
func (l *Logger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
}

// ensureOpen (re)opens the file when it is not open yet or when the path
// no longer points to the open file (moved by log rotation).
func (l *Logger) ensureOpen() error {
	if l.f != nil {
		cur, errPath := os.Stat(l.path)
		open, errOpen := l.f.Stat()
		if errPath == nil && errOpen == nil && os.SameFile(cur, open) {
			return nil
		}
		l.f.Close()
		l.f = nil
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	l.f = f
	l.warned = false
	return nil
}

func (l *Logger) fail(err error) {
	if !l.warned && l.log != nil {
		l.log.Warn("sign-in log cannot be written", "path", l.path, "error", err)
	}
	l.warned = true
}

// token keeps a bare value to a character set that needs no quoting.
func token(s string) string {
	if s == "" {
		return "-"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("._:-/@", r):
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 128 {
			break
		}
	}
	return b.String()
}

// quote returns s in double quotes with quotes, backslashes, control
// characters, spaces and "=" escaped, so that no "key=value" pair can be
// forged inside the name. Long names are cut.
func quote(s string) string {
	if r := []rune(s); len(r) > 128 {
		s = string(r[:128])
	}
	return nameEscaper.Replace(strconv.QuoteToASCII(s))
}

var nameEscaper = strings.NewReplacer(" ", `\x20`, "=", `\x3d`)
