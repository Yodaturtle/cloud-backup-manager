package logging

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRedaction(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "debug")
	l.Info("test",
		"password", "hunter2",
		"key_passphrase", "pp",
		"Authorization", "Bearer abc",
		"session_token", "tok",
		"error", errors.New("parse failed: -----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"),
		"path", "/tmp/evil\nforged log line",
	)
	out := buf.String()
	for _, secret := range []string{"hunter2", "\"pp\"", "Bearer abc", "\"tok\"", "AAAA"} {
		if strings.Contains(out, secret) {
			t.Errorf("log output leaked %q: %s", secret, out)
		}
	}
	if strings.Count(out, "\n") != 1 {
		t.Errorf("control characters must not create additional log lines: %q", out)
	}
}

func TestRotatingFile(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/app.log"
	r, err := OpenRotating(p, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"aaaaaaaa\n", "bbbbbbbb\n", "cccccccc\n"} {
		r.Write([]byte(s)) // each write exceeds the limit together with the previous one
	}
	if err := r.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := r.Rotate(); err != nil { // empty file: no new rotation
		t.Fatal(err)
	}
	r.Write([]byte("dddd\n"))
	r.Close()
	want := map[string]string{"app.log": "dddd\n", "app.log.1": "cccccccc\n", "app.log.2": "bbbbbbbb\n", "app.log.3": "aaaaaaaa\n"}
	for name, content := range want {
		b, err := os.ReadFile(dir + "/" + name)
		if err != nil || string(b) != content {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
	if _, err := os.Stat(dir + "/app.log.4"); err == nil {
		t.Error("unexpected extra file")
	}

	limited, _ := OpenRotating(p, 1<<20, 2)
	limited.Write([]byte("x\n"))
	limited.Rotate()
	limited.Close()
	if _, err := os.Stat(dir + "/app.log.3"); err == nil {
		t.Error("keep limit not applied")
	}
}
