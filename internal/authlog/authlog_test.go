package authlog

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func fixed(l *Logger) {
	l.now = func() time.Time { return time.Date(2026, 1, 1, 11, 0, 0, 0, time.UTC) }
}

func read(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func TestDisabledLoggerIsNoop(t *testing.T) {
	var l *Logger = Open("", nil, nil)
	l.Write(Failed, "203.0.113.5", "alice")
	l.Close()
}

func TestLineFormatAndTimezone(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Berlin")
	p := filepath.Join(t.TempDir(), "logs", "auth.log")
	l := Open(p, loc, nil)
	fixed(l)
	l.Write(Failed, "203.0.113.5", "user@example.com", "method", "password", "reason", "invalid_credentials")
	l.Write(Success, "2001:db8::1", "alice", "method", "passkey")
	l.Close()
	lines := read(t, p)
	want := []string{
		`2026-01-01T12:00:00+01:00 auth_failed ip=203.0.113.5 user="user@example.com" method=password reason=invalid_credentials`,
		`2026-01-01T12:00:00+01:00 auth_success ip=2001:db8::1 user="alice" method=passkey`,
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s", strings.Join(lines, "\n"))
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
}

func TestNoLineInjection(t *testing.T) {
	p := filepath.Join(t.TempDir(), "auth.log")
	l := Open(p, time.UTC, nil)
	fixed(l)
	l.Write(Failed, "203.0.113.5", "x\" ip=198.51.100.1\n2026-01-01T00:00:00Z auth_success ip=198.51.100.2 user=\"admin", "reason", "a b\nc")
	l.Close()
	lines := read(t, p)
	if len(lines) != 1 {
		t.Fatalf("line injected: %q", lines)
	}
	// The fail2ban expression sees exactly one IP: the real one.
	re := regexp.MustCompile(`^\S+ (auth_failed|auth_throttled|token_invalid) ip=(\S+) `)
	m := re.FindStringSubmatch(lines[0])
	if m == nil || m[2] != "203.0.113.5" || strings.Count(lines[0], " ip=") != 1 {
		t.Fatalf("line: %s", lines[0])
	}
	if !strings.HasSuffix(lines[0], " reason=a_b_c") {
		t.Fatalf("field not sanitized: %s", lines[0])
	}
}

func TestReopensAfterRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.log")
	l := Open(p, time.UTC, nil)
	l.Write(Failed, "203.0.113.5", "a")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	l.Write(Failed, "203.0.113.6", "b")
	os.Remove(p)
	l.Write(Failed, "203.0.113.7", "c")
	l.Close()
	if got := read(t, p+".1"); len(got) != 1 || !strings.Contains(got[0], "203.0.113.5") {
		t.Fatalf("rotated: %q", got)
	}
	if got := read(t, p); len(got) != 1 || !strings.Contains(got[0], "203.0.113.7") {
		t.Fatalf("current: %q", got)
	}
}

func TestAppendsToExistingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "auth.log")
	os.WriteFile(p, []byte("existing\n"), 0o640)
	l := Open(p, time.UTC, nil)
	l.Write(Success, "203.0.113.5", "a")
	l.Close()
	if got := read(t, p); len(got) != 2 || got[0] != "existing" {
		t.Fatalf("%q", got)
	}
}
