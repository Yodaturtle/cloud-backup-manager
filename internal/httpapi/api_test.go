package httpapi

import (
	"bytes"
	"cloudbackupmanager/internal/authlog"
	"cloudbackupmanager/internal/mail"
	"cloudbackupmanager/internal/retention"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/docker"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/notify"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/repo"
	"cloudbackupmanager/internal/repokeys"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
	"cloudbackupmanager/internal/users"
)

type env struct {
	t   *testing.T
	srv *httptest.Server
	api Deps
	log *syncBuffer
}

// syncBuffer collects log output of the API for secret leak tests.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newEnv(t *testing.T) *env {
	return newEnvWith(t, nil)
}

func newEnvWith(t *testing.T, authLog *authlog.Logger) *env {
	t.Helper()
	testutil.FastArgon2(t)
	db := testutil.DB(t)
	cfg := config.Config{DataDir: t.TempDir(), DefaultTimezone: "UTC", InsecureCookies: true}
	st, err := settings.Load(context.Background(), db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	logBuf := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	box := testutil.Box(t)
	us := users.NewStore(db)
	rec := audit.NewRecorder(db, log)
	priv := privsession.NewStore(func() (time.Duration, time.Duration) { return time.Hour, 4 * time.Hour })
	d := Deps{Config: cfg, DB: db, Log: log, Box: box, Settings: st, Users: us, Sessions: auth.NewSessionStore(db),
		Throttle: auth.NewThrottle(db), Recovery: auth.NewRecoveryCodes(db, box), Passkeys: auth.NewPasskeys(db, us),
		Audit: rec, Servers: servers.NewService(servers.NewStore(db, box), priv, rec, log), Priv: priv, Jobs: jobs.NewStore(db), Docker: docker.NewStore(db), Keys: repokeys.New(db, box),
		AuthLog: authLog, SchemaVersion: 1, Started: time.Now()}
	d.Engine = engine.New(engine.NewStore(db), d.Jobs, d.Servers, repo.New(t.TempDir()), rec, st, log)
	d.Retention = retention.New(db, st, rec, log, nil)
	d.Mail = mail.New(db, st, box, log)
	d.Notifier = notify.New(db, st, box, log)
	d.Notifier.Mail = d.Mail
	d.Engine.SetNotifier(d.Notifier)
	d.Engine.SetKeys(d.Keys)
	srv := httptest.NewServer(New(d))
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, api: d, log: logBuf}
}

// client is a browser-like API client with its own cookie and CSRF token.
type client struct {
	e      *env
	cookie *http.Cookie
	csrf   string
}

type resp struct {
	Status int
	Body   map[string]any
	Header http.Header
}

func (r resp) code() string {
	if e, ok := r.Body["error"].(map[string]any); ok {
		c, _ := e["code"].(string)
		return c
	}
	return ""
}

func (c *client) do(method, path string, body any, extra ...string) resp {
	c.e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-CBM-Request", "1")
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] == "" {
			req.Header.Del(extra[i])
		} else {
			req.Header.Set(extra[i], extra[i+1])
		}
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer res.Body.Close()
	for _, ck := range res.Cookies() {
		if ck.Name == auth.InsecureSessionCookieName {
			if ck.MaxAge < 0 {
				c.cookie = nil
			} else {
				c.cookie = ck
			}
		}
	}
	out := resp{Status: res.StatusCode, Header: res.Header, Body: map[string]any{}}
	json.NewDecoder(res.Body).Decode(&out.Body)
	if tok, ok := out.Body["csrf_token"].(string); ok {
		c.csrf = tok
	}
	if s, ok := out.Body["session"].(map[string]any); ok {
		if tok, ok := s["csrf_token"].(string); ok {
			c.csrf = tok
		}
	}
	return out
}

const adminPassword = "correct horse battery"

func (e *env) setup() *client {
	c := &client{e: e}
	r := c.do("POST", "/api/v1/setup", map[string]any{"username": "admin", "display_name": "Admin",
		"password": adminPassword, "external_url": "https://backup.example.net", "timezone": "Europe/Berlin", "language": "de"})
	if r.Status != 200 {
		e.t.Fatalf("setup: %d %v", r.Status, r.Body)
	}
	return c
}

func (e *env) login(user, pw string) (*client, resp) {
	c := &client{e: e}
	r := c.do("POST", "/api/v1/auth/login", map[string]any{"username": user, "password": pw})
	return c, r
}

func (e *env) expireStepUp(c *client) {
	old := dbtime.Format(time.Now().Add(-time.Hour))
	if _, err := e.api.DB.Exec(`UPDATE web_sessions SET created_at = ?, step_up_at = NULL`, old); err != nil {
		e.t.Fatal(err)
	}
}

func TestSetupFlow(t *testing.T) {
	e := newEnv(t)
	anon := &client{e: e}
	if r := anon.do("GET", "/api/v1/setup/status", nil); r.Body["initialized"] != false {
		t.Fatalf("status: %v", r.Body)
	}
	if r := anon.do("GET", "/api/v1/dashboard", nil); r.Status != http.StatusConflict || r.code() != "SETUP_REQUIRED" {
		t.Fatalf("before setup: %d %v", r.Status, r.Body)
	}
	bad := anon.do("POST", "/api/v1/setup", map[string]any{"username": "a", "display_name": "", "password": "short",
		"external_url": "ftp://x", "timezone": "UTC"})
	if bad.Status != http.StatusUnprocessableEntity {
		t.Fatalf("invalid setup: %d", bad.Status)
	}
	c := e.setup()
	if c.cookie == nil || c.csrf == "" {
		t.Fatal("setup did not start a session")
	}
	if r := c.do("GET", "/api/v1/dashboard", nil); r.Status != 200 {
		t.Fatalf("dashboard: %d %v", r.Status, r.Body)
	}
	// A second setup must be rejected.
	again := anon.do("POST", "/api/v1/setup", map[string]any{"username": "evil", "display_name": "Evil",
		"password": adminPassword, "external_url": "https://evil.example.net", "timezone": "UTC"})
	if again.Status != http.StatusConflict {
		t.Fatalf("second setup: %d", again.Status)
	}
	if r := anon.do("GET", "/api/v1/setup/status", nil); r.Body["external_url"] != nil {
		t.Fatal("setup status leaks details after initialization")
	}
}

func TestLoginLogoutAndCSRF(t *testing.T) {
	e := newEnv(t)
	e.setup()
	if _, r := e.login("admin", "wrong password!"); r.Status != http.StatusUnauthorized || r.code() != "INVALID_CREDENTIALS" {
		t.Fatalf("wrong password: %d %v", r.Status, r.Body)
	}
	if _, r := e.login("nobody", "wrong password!"); r.code() != "INVALID_CREDENTIALS" {
		t.Fatalf("unknown user must look identical: %v", r.Body)
	}
	c, r := e.login("admin", adminPassword)
	if r.Status != 200 || r.Body["authenticated"] != true {
		t.Fatalf("login: %d %v", r.Status, r.Body)
	}
	// Missing CSRF token.
	if r := c.do("PATCH", "/api/v1/account", map[string]any{"theme": "light"}, "X-CSRF-Token", ""); r.code() != "CSRF_FAILED" {
		t.Fatalf("csrf token missing: %v", r.Body)
	}
	// Missing custom request header.
	if r := c.do("POST", "/api/v1/auth/login", map[string]any{"username": "admin", "password": adminPassword}, "X-CBM-Request", ""); r.code() != "CSRF_FAILED" {
		t.Fatalf("request header missing: %v", r.Body)
	}
	if r := c.do("PATCH", "/api/v1/account", map[string]any{"theme": "light"}); r.Status != 200 || r.Body["theme"] != "light" {
		t.Fatalf("account update: %d %v", r.Status, r.Body)
	}
	if r := c.do("PATCH", "/api/v1/account", map[string]any{"theme": "purple"}); r.Status != http.StatusUnprocessableEntity {
		t.Fatalf("invalid theme: %d", r.Status)
	}
	saved := c.cookie
	if r := c.do("POST", "/api/v1/auth/logout", map[string]any{}); r.Status != 200 {
		t.Fatalf("logout: %d", r.Status)
	}
	c.cookie = saved
	if r := c.do("GET", "/api/v1/account", nil); r.Status != http.StatusUnauthorized {
		t.Fatalf("session valid after logout: %d", r.Status)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	e.setup()
	var last resp
	for i := 0; i < 12; i++ {
		_, last = e.login("admin", "wrong password!")
	}
	if last.Status != http.StatusTooManyRequests || last.Header.Get("Retry-After") == "" {
		t.Fatalf("expected rate limit, got %d", last.Status)
	}
	if _, r := e.login("admin", adminPassword); r.Status != http.StatusTooManyRequests {
		t.Fatal("correct password must not bypass an active lock")
	}
}

func TestRBACAndUserManagement(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	r := admin.do("POST", "/api/v1/users", map[string]any{"username": "viewer1", "display_name": "Viewer",
		"role": "viewer", "password": "viewer password 1"})
	if r.Status != http.StatusCreated || r.Body["must_change_password"] != true {
		t.Fatalf("create user: %d %v", r.Status, r.Body)
	}
	viewerID := r.Body["id"].(string)
	if r := admin.do("POST", "/api/v1/users", map[string]any{"username": "VIEWER1", "display_name": "Dup",
		"role": "viewer", "password": "viewer password 1"}); r.Status != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate username: %d", r.Status)
	}

	viewer, lr := e.login("viewer1", "viewer password 1")
	if lr.Body["must_change_password"] != true {
		t.Fatal("initial password change not enforced")
	}
	if r := viewer.do("GET", "/api/v1/dashboard", nil); r.code() != "PASSWORD_CHANGE_REQUIRED" {
		t.Fatalf("expected password change requirement: %v", r.Body)
	}
	if r := viewer.do("POST", "/api/v1/account/password", map[string]any{"current_password": "viewer password 1",
		"new_password": "viewer password 2"}); r.Status != 200 {
		t.Fatalf("password change: %d %v", r.Status, r.Body)
	}
	if r := viewer.do("GET", "/api/v1/dashboard", nil); r.Status != 200 {
		t.Fatalf("viewer dashboard: %d", r.Status)
	}
	for _, p := range []struct{ m, path string }{{"GET", "/api/v1/users"}, {"POST", "/api/v1/servers"},
		{"PATCH", "/api/v1/settings/general"}, {"POST", "/api/v1/system/self-check"}, {"GET", "/api/v1/privileged-sessions"}} {
		if r := viewer.do(p.m, p.path, map[string]any{}); r.Status != http.StatusForbidden || r.code() != "FORBIDDEN" {
			t.Errorf("%s %s: %d %v", p.m, p.path, r.Status, r.Body)
		}
	}
	// Viewers do not see security events.
	ar := viewer.do("GET", "/api/v1/audit", nil)
	for _, it := range ar.Body["items"].([]any) {
		if it.(map[string]any)["category"] == "security" {
			t.Fatal("viewer sees security audit events")
		}
	}
	if r := viewer.do("GET", "/api/v1/settings", nil); r.Body["security"] != nil {
		t.Fatal("viewer sees security settings")
	}

	// Role change requires step-up once the login is no longer fresh.
	e.expireStepUp(admin)
	if r := admin.do("PATCH", "/api/v1/users/"+viewerID, map[string]any{"role": "operator"}); r.code() != "STEP_UP_REQUIRED" {
		t.Fatalf("expected step-up: %v", r.Body)
	}
	if r := admin.do("POST", "/api/v1/auth/step-up/password", map[string]any{"password": "nope nope nope"}); r.Status != http.StatusUnauthorized {
		t.Fatalf("wrong step-up password: %d", r.Status)
	}
	if r := admin.do("POST", "/api/v1/auth/step-up/password", map[string]any{"password": adminPassword}); r.Status != 200 {
		t.Fatalf("step-up: %d %v", r.Status, r.Body)
	}
	if r := admin.do("PATCH", "/api/v1/users/"+viewerID, map[string]any{"role": "operator"}); r.Status != 200 || r.Body["role"] != "operator" {
		t.Fatalf("role change: %d %v", r.Status, r.Body)
	}
	// Self protection and last admin.
	adminID := admin.do("GET", "/api/v1/account", nil).Body["user"].(map[string]any)["id"].(string)
	if r := admin.do("DELETE", "/api/v1/users/"+adminID, nil); r.code() != "SELF_MODIFICATION" {
		t.Fatalf("self delete: %v", r.Body)
	}
	if r := admin.do("PATCH", "/api/v1/users/"+adminID, map[string]any{"enabled": false}); r.code() != "SELF_MODIFICATION" {
		t.Fatalf("self disable: %v", r.Body)
	}
	// Disabling a user ends its sessions immediately.
	if r := admin.do("PATCH", "/api/v1/users/"+viewerID, map[string]any{"enabled": false}); r.Status != 200 {
		t.Fatalf("disable: %d %v", r.Status, r.Body)
	}
	if r := viewer.do("GET", "/api/v1/dashboard", nil); r.Status != http.StatusUnauthorized {
		t.Fatalf("disabled user still logged in: %d", r.Status)
	}
	if r := admin.do("DELETE", "/api/v1/users/"+viewerID, nil); r.Status != 200 {
		t.Fatalf("delete: %d %v", r.Status, r.Body)
	}
}

func TestRecoveryLoginForcesPasswordChange(t *testing.T) {
	e := newEnv(t)
	c := &client{e: e}
	r := c.do("POST", "/api/v1/setup", map[string]any{"username": "admin", "display_name": "Admin",
		"password": adminPassword, "external_url": "https://backup.example.net", "timezone": "UTC"})
	codes := r.Body["recovery_codes"].([]any)
	if len(codes) != 10 {
		t.Fatalf("codes: %v", codes)
	}
	rc := &client{e: e}
	if r := rc.do("POST", "/api/v1/auth/login/recovery", map[string]any{"username": "admin", "code": "AAAA-BBBB-CCCC-DDDD"}); r.Status != http.StatusUnauthorized {
		t.Fatalf("invalid code: %d", r.Status)
	}
	r = rc.do("POST", "/api/v1/auth/login/recovery", map[string]any{"username": "admin", "code": codes[0]})
	if r.Status != 200 || r.Body["must_change_password"] != true || r.Body["step_up_valid"] == true {
		t.Fatalf("recovery login: %d %v", r.Status, r.Body)
	}
	// Without the current password (lost), the forced change is allowed.
	if r := rc.do("POST", "/api/v1/account/password", map[string]any{"new_password": "a brand new password"}); r.Status != 200 {
		t.Fatalf("forced change: %d %v", r.Status, r.Body)
	}
	if r := rc.do("POST", "/api/v1/auth/login/recovery", map[string]any{"username": "admin", "code": codes[0]}); r.Status != http.StatusUnauthorized {
		t.Fatal("recovery code reusable")
	}
}

func TestSettingsEndpoint(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	if r := admin.do("PATCH", "/api/v1/settings/general", map[string]any{"default_retention": 5}); r.Status != 200 {
		t.Fatalf("update: %d %v", r.Status, r.Body)
	}
	if r := admin.do("PATCH", "/api/v1/settings/storage", map[string]any{"critical_free_percent": 50}); r.Status != http.StatusUnprocessableEntity {
		t.Fatalf("invalid: %d", r.Status)
	}
	if r := admin.do("PATCH", "/api/v1/settings/system", map[string]any{"initialized": false}); r.Status != http.StatusNotFound {
		t.Fatalf("system section must not be editable: %d", r.Status)
	}
	e.expireStepUp(admin)
	if r := admin.do("PATCH", "/api/v1/settings/security", map[string]any{"privileged_idle_minutes": 30}); r.code() != "STEP_UP_REQUIRED" {
		t.Fatalf("security without step-up: %v", r.Body)
	}
	entries, _, _ := e.api.Audit.List(context.Background(), audit.Filter{Search: "settings.updated"})
	if len(entries) != 1 || entries[0].Metadata["changed_fields"] == nil {
		t.Fatalf("audit: %+v", entries)
	}
}

func TestServerValidationAndNotFound(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	r := admin.do("POST", "/api/v1/servers", map[string]any{"name": "", "host": "bad host", "username": "x", "auth_type": "password"})
	if r.Status != http.StatusUnprocessableEntity {
		t.Fatalf("validation: %d %v", r.Status, r.Body)
	}
	r = admin.do("POST", "/api/v1/servers", map[string]any{"name": "Web", "host": "web.example.net", "username": "backup",
		"auth_type": "password", "password": "secret"})
	if r.Status != http.StatusCreated || r.Body["has_password"] != true || r.Body["setup_state"] != "new" {
		t.Fatalf("create: %d %v", r.Status, r.Body)
	}
	raw, _ := json.Marshal(r.Body)
	if strings.Contains(string(raw), "secret") {
		t.Fatal("secret returned by API")
	}
	var enc []byte
	e.api.DB.QueryRow(`SELECT encrypted_password FROM servers`).Scan(&enc)
	if bytes.Contains(enc, []byte("secret")) || len(enc) == 0 {
		t.Fatal("password not encrypted at rest")
	}
	if r := admin.do("GET", "/api/v1/servers/00000000-0000-7000-8000-000000000000", nil); r.Status != http.StatusNotFound {
		t.Fatalf("not found: %d", r.Status)
	}
	if r := admin.do("POST", "/api/v1/servers/"+r.Body["id"].(string)+"/privileged-session", map[string]any{"method": "su"}); r.Status != http.StatusUnprocessableEntity {
		t.Fatalf("privileged validation: %d", r.Status)
	}
}

func TestStrictJSONAndUnknownEndpoint(t *testing.T) {
	e := newEnv(t)
	c := &client{e: e}
	if r := c.do("POST", "/api/v1/setup", map[string]any{"username": "admin", "surprise": true}); r.code() != "INVALID_JSON" {
		t.Fatalf("unknown field: %v", r.Body)
	}
	if r := c.do("GET", "/api/v1/nope", nil); r.Status != http.StatusNotFound {
		t.Fatalf("unknown endpoint: %d", r.Status)
	}
}

func TestResolveClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct{ remote, xff, want string }{
		{"198.51.100.7:1234", "203.0.113.9", "198.51.100.7"},                    // untrusted peer: header ignored
		{"10.0.0.5:1234", "203.0.113.9", "203.0.113.9"},                         // trusted proxy
		{"10.0.0.5:1234", "203.0.113.66, 203.0.113.9, 10.0.0.4", "203.0.113.9"}, // rightmost untrusted
		{"10.0.0.5:1234", "garbage", "10.0.0.5"},
		{"[::ffff:10.0.0.5]:1", "", "10.0.0.5"},
	}
	for _, c := range cases {
		if got := resolveClientIP(c.remote, c.xff, trusted); got != c.want {
			t.Errorf("%s / %q: got %s want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestSecurityHeadersAndHealth(t *testing.T) {
	e := newEnv(t)
	res, err := http.Get(e.srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("health: %d %v", res.StatusCode, res.Header)
	}
	res, _ = http.Get(e.srv.URL + "/ready")
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("ready: %d", res.StatusCode)
	}
}

func TestPasskeyCeremonyRejection(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	anon := &client{e: e}
	r := anon.do("POST", "/api/v1/auth/passkey/login/begin", map[string]any{})
	if r.Status != 200 {
		t.Fatalf("begin: %d %v", r.Status, r.Body)
	}
	opts, _ := json.Marshal(r.Body["options"])
	if !strings.Contains(string(opts), `"rpId":"backup.example.net"`) {
		t.Fatalf("relying party id missing: %s", opts)
	}
	fin := anon.do("POST", "/api/v1/auth/passkey/login/finish", map[string]any{"ceremony_id": "unknown",
		"credential": map[string]any{"id": "x"}})
	if fin.code() != "PASSKEY_REJECTED" {
		t.Fatalf("bogus finish: %v", fin.Body)
	}
	// Registration requires a fresh authentication.
	e.expireStepUp(admin)
	if r := admin.do("POST", "/api/v1/account/passkeys/register/begin", map[string]any{}); r.code() != "STEP_UP_REQUIRED" {
		t.Fatalf("register without step-up: %v", r.Body)
	}
	admin.do("POST", "/api/v1/auth/step-up/password", map[string]any{"password": adminPassword})
	r = admin.do("POST", "/api/v1/account/passkeys/register/begin", map[string]any{})
	if r.Status != 200 || r.Body["ceremony_id"] == "" {
		t.Fatalf("register begin: %d %v", r.Status, r.Body)
	}
}

func TestDescribeRepositoryPercentages(t *testing.T) {
	info := describeRepository(t.TempDir(), settings.Storage{WarningFreePercent: 15, CriticalFreePercent: 5})
	if !info.Writable || info.TotalBytes == 0 || info.FreePercent < 0 || info.FreePercent > 100 {
		t.Fatalf("unexpected info: %+v", info)
	}
	if usable := info.UsedBytes + info.FreeBytes; usable > 0 && int(info.FreeBytes*100/usable) != info.FreePercent {
		t.Fatalf("free percent must refer to usable space: %+v", info)
	}
}

func TestJobEndpointsBasics(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	if r := admin.do("GET", "/api/v1/jobs", nil); r.Status != 200 {
		t.Fatalf("list: %d", r.Status)
	}
	r := admin.do("POST", "/api/v1/jobs", map[string]any{"server_id": "0192f0a2-0000-7000-8000-000000000001", "name": "",
		"retention": 0, "schedule": map[string]any{"type": "daily", "time": "3:00"}, "sources": []any{}})
	if r.Status != http.StatusUnprocessableEntity {
		t.Fatalf("invalid job: %d %v", r.Status, r.Body)
	}
	fields := r.Body["error"].(map[string]any)["fields"].(map[string]any)
	for _, k := range []string{"name", "retention", "schedule", "sources", "server_id"} {
		if fields[k] == nil {
			t.Errorf("missing field error %s", k)
		}
	}
	p := admin.do("POST", "/api/v1/jobs/schedule-preview", map[string]any{"schedule": map[string]any{"type": "weekly", "time": "02:30",
		"weekdays": []int{1}}, "timezone": "Europe/Berlin"})
	if p.Status != 200 || len(p.Body["next"].([]any)) != 5 {
		t.Fatalf("preview: %d %v", p.Status, p.Body)
	}
	if r := admin.do("POST", "/api/v1/jobs/0192f0a2-0000-7000-8000-000000000009/run", map[string]any{}); r.Status != http.StatusNotFound {
		t.Fatalf("run unknown job: %d", r.Status)
	}
	admin.do("POST", "/api/v1/users", map[string]any{"username": "viewer1", "display_name": "V", "role": "viewer", "password": "viewer password 1"})
	viewer, _ := e.login("viewer1", "viewer password 1")
	viewer.do("POST", "/api/v1/account/password", map[string]any{"current_password": "viewer password 1", "new_password": "viewer password 2"})
	if r := viewer.do("POST", "/api/v1/jobs", map[string]any{}); r.Status != http.StatusForbidden {
		t.Fatalf("viewer create: %d", r.Status)
	}
	if r := viewer.do("GET", "/api/v1/runs", nil); r.Status != 200 {
		t.Fatalf("viewer runs: %d", r.Status)
	}
}

func TestMailSettingsHideSecrets(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	r := admin.do("PATCH", "/api/v1/settings/mail", map[string]any{"mode": "simulation", "transport": "smtp", "smtp_host": "mail.example.org",
		"smtp_port": 587, "smtp_encryption": "starttls", "smtp_auth": true, "smtp_username": "alerts", "smtp_password": "smtp-secret",
		"from_address": "backup@example.org", "smtp_password_enc": "attacker-controlled", "checked_hash": "forged", "account_refresh_enc": "x"})
	if r.Status != 200 {
		t.Fatalf("update: %d %v", r.Status, r.Body)
	}
	g := admin.do("GET", "/api/v1/settings", nil)
	m := g.Body["mail"].(map[string]any)
	if m["has_smtp_password"] != true || m["smtp_password_enc"] != nil || m["verified"] != false || strings.Contains(fmt.Sprint(g.Body), "smtp-secret") {
		t.Fatalf("secret exposed or not stored: %v", m)
	}
	var stored string
	e.api.DB.QueryRow(`SELECT value_json FROM settings WHERE key = 'mail'`).Scan(&stored)
	for _, bad := range []string{"smtp-secret", "attacker-controlled", "forged", `"account_refresh_enc":"x"`} {
		if strings.Contains(stored, bad) {
			t.Fatalf("%q stored: %s", bad, stored)
		}
	}
	// Live is refused until the connection was checked.
	if bad := admin.do("PATCH", "/api/v1/settings/mail", map[string]any{"mode": "live"}); bad.Status != http.StatusUnprocessableEntity {
		t.Fatalf("live without check accepted: %d", bad.Status)
	}
	if bad := admin.do("PATCH", "/api/v1/settings/mail", map[string]any{"smtp_encryption": "none"}); bad.Status != http.StatusUnprocessableEntity {
		t.Fatalf("sign-in without encryption accepted: %d", bad.Status)
	}
	// Recipients and events stay in the notifications section.
	if n := admin.do("PATCH", "/api/v1/settings/notifications", map[string]any{"enabled": true, "recipients": []string{"ops@example.org"}}); n.Status != 200 {
		t.Fatalf("notifications: %d %v", n.Status, n.Body)
	}
	if l := admin.do("GET", "/api/v1/mail/log", nil); l.Status != 200 {
		t.Fatalf("log: %d", l.Status)
	}
}

// : failing operations must not leak credentials into responses,
// logs or the audit log.
func TestSecretsNeverLeak(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	const secret = "S3cr3t-Leak-Canary-9f2"
	r := admin.do("POST", "/api/v1/servers", map[string]any{"name": "leak", "host": "127.0.0.1", "ssh_port": 1, "username": "u",
		"auth_type": "password", "password": secret})
	if r.Status != http.StatusCreated {
		t.Fatalf("create: %d %v", r.Status, r.Body)
	}
	id := r.Body["id"].(string)
	bodies := []string{fmt.Sprint(r.Body)}
	for _, p := range []struct{ m, path string }{{"POST", "/api/v1/servers/" + id + "/test-connection"}, {"GET", "/api/v1/servers/" + id},
		{"POST", "/api/v1/servers/" + id + "/health-check"}, {"GET", "/api/v1/servers"}} {
		bodies = append(bodies, fmt.Sprint(admin.do(p.m, p.path, map[string]any{}).Body))
	}
	// Invalid private key material must not be echoed either.
	bad := admin.do("POST", "/api/v1/servers", map[string]any{"name": "k", "host": "127.0.0.1", "username": "u", "auth_type": "ssh_key",
		"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n" + secret + "\n-----END OPENSSH PRIVATE KEY-----"})
	bodies = append(bodies, fmt.Sprint(bad.Body))
	var audit strings.Builder
	rows, _ := e.api.DB.Query(`SELECT metadata_json FROM audit_events`)
	for rows.Next() {
		var m string
		rows.Scan(&m)
		audit.WriteString(m)
	}
	rows.Close()
	for i, b := range bodies {
		if strings.Contains(b, secret) {
			t.Errorf("response %d contains the secret: %s", i, b)
		}
	}
	if strings.Contains(e.log.String(), secret) || strings.Contains(audit.String(), secret) {
		t.Error("secret found in logs or audit log")
	}
}

// RBAC bypass: data-exposing and destructive endpoints of the
// later phases are administrator-only.
func TestRBACForRestoreAndRecoveryEndpoints(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	for _, role := range []string{"viewer", "operator"} {
		admin.do("POST", "/api/v1/users", map[string]any{"username": role + "1", "display_name": role, "role": role, "password": role + " password 1"})
		c, _ := e.login(role+"1", role+" password 1")
		for _, p := range []struct{ m, path string }{
			{"GET", "/api/v1/exports"}, {"GET", "/api/v1/exports/x/download"}, {"POST", "/api/v1/restore-points/x/exports"},
			{"POST", "/api/v1/restores"}, {"POST", "/api/v1/restores/preview"}, {"POST", "/api/v1/restores/x/cancel"},
			{"POST", "/api/v1/jobs/x/test-restore"}, {"POST", "/api/v1/jobs/x/encrypt"}, {"POST", "/api/v1/jobs/x/gc"},
			{"GET", "/api/v1/notifications"}, {"POST", "/api/v1/mail/test"}, {"POST", "/api/v1/mail/check"}, {"GET", "/api/v1/mail/log"}, {"GET", "/api/v1/system/recovery-bundle"},
			{"PATCH", "/api/v1/settings/notifications"}, {"POST", "/api/v1/jobs/preview-scan"},
		} {
			if r := c.do(p.m, p.path, map[string]any{}); r.Status != http.StatusForbidden {
				t.Errorf("%s %s %s: %d", role, p.m, p.path, r.Status)
			}
		}
		if role == "operator" {
			if r := c.do("POST", "/api/v1/jobs/x/run", map[string]any{"full_baseline": "all"}); r.Status != http.StatusForbidden {
				t.Errorf("operator full baseline: %d", r.Status)
			}
		}
		// Viewers never see the notification settings (SMTP data).
		if role == "viewer" {
			if g := c.do("GET", "/api/v1/settings", nil); g.Body["notifications"] != nil {
				t.Error("viewer sees notification settings")
			}
		}
	}
}

// The repository summary splits the used space into own and other data.
func TestRepositoryUsageSplit(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	os.MkdirAll(filepath.Join(e.api.Engine.Repo().Root(), "jobs", "0192f0a2-0000-7000-8000-00000000dead", "objects"), 0o700)
	os.WriteFile(filepath.Join(e.api.Engine.Repo().Root(), "jobs", "0192f0a2-0000-7000-8000-00000000dead", "objects", "x"), bytes.Repeat([]byte("x"), 64<<10), 0o600)
	// The page never waits for the measurement: refresh starts it in the
	// background and the page polls until "measuring" is false.
	r := admin.do("GET", "/api/v1/repository/summary?refresh=true", nil)
	var u map[string]any
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		r = admin.do("GET", "/api/v1/repository/summary", nil)
		if m, ok := r.Body["usage"].(map[string]any); ok && r.Body["measuring"] == false && m["orphaned_bytes"].(float64) >= 64<<10 {
			u = m
			break
		}
	}
	if r.Status != 200 || u == nil {
		t.Fatalf("summary: %d %v", r.Status, r.Body)
	}
	repoInfo := r.Body["repository"].(map[string]any)
	own, other, used := u["own_bytes"].(float64), u["other_bytes"].(float64), repoInfo["used_bytes"].(float64)
	if u["orphaned_bytes"].(float64) < 64<<10 || own <= 0 || (other > 0 && (own+other < used-(1<<20) || own+other > used+(1<<20))) {
		t.Fatalf("usage: %v (used %v)", u, used)
	}
	// The dashboard never blocks on the measurement.
	if d := admin.do("GET", "/api/v1/dashboard", nil); d.Status != 200 {
		t.Fatalf("dashboard: %d", d.Status)
	}
}

func TestSignInLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "auth.log")
	e := newEnvWith(t, authlog.Open(p, time.UTC, nil))
	e.setup()
	e.login("admin", "wrong password!")
	e.login("x\" ip=192.0.2.9", "wrong password!")
	e.login("admin", adminPassword)
	for i := 0; i < 12; i++ {
		e.login("admin", "wrong password!")
	}
	anon := &client{e: e}
	anon.do("POST", "/api/v1/auth/passkey/login/finish", map[string]any{"ceremony_id": "nope", "credential": map[string]any{}})
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	re := regexp.MustCompile(`^\S+ (auth_success|auth_failed|auth_throttled|token_invalid) ip=(\S+) user="(?:[^"\\]|\\.)*"( [a-z_]+=\S+)*$`)
	counts := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		m := re.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("line does not match the documented format: %q", line)
		}
		if m[2] != "127.0.0.1" {
			t.Fatalf("wrong client address in %q", line)
		}
		counts[m[1]]++
	}
	if counts["auth_success"] != 2 || counts["auth_failed"] < 3 || counts["auth_throttled"] == 0 {
		t.Fatalf("events: %v\n%s", counts, text)
	}
	for _, want := range []string{`method=setup`, `method=password reason=invalid_credentials`, `method=passkey reason=passkey_rejected`} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "wrong password") || strings.Contains(text, adminPassword) || strings.Contains(text, " ip=192.0.2.9") {
		t.Fatalf("secret or forged field in the sign-in log:\n%s", text)
	}
}

func TestRetentionEndpoints(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	if r := c.do("GET", "/api/v1/retention", nil); r.Status != 200 || r.Body["last"] != nil {
		t.Fatalf("status: %d %v", r.Status, r.Body)
	}
	set := c.do("PATCH", "/api/v1/settings/retention", map[string]any{"audit_days": 0, "run_history_days": 30, "restore_history_days": 30,
		"notification_days": 30, "deleted_point_days": 30, "directory_cache_days": 30, "application_log_days": 30, "export_hours": 0})
	if set.Status != 200 {
		t.Fatalf("update: %d %v", set.Status, set.Body)
	}
	if ret, _ := set.Body["retention"].(map[string]any); ret["audit_days"] != float64(0) || ret["export_hours"] != float64(0) {
		t.Fatalf("retention: %v", set.Body["retention"])
	}
	if bad := c.do("PATCH", "/api/v1/settings/retention", map[string]any{"audit_days": -1}); bad.Status != http.StatusUnprocessableEntity {
		t.Fatalf("negative period accepted: %d", bad.Status)
	}
	if r := c.do("POST", "/api/v1/retention/run", map[string]any{}); r.Status != 200 || r.Body["last"] == nil {
		t.Fatalf("run: %d %v", r.Status, r.Body)
	}
	e.expireStepUp(c)
	if r := c.do("POST", "/api/v1/retention/run", map[string]any{}); r.code() != "STEP_UP_REQUIRED" {
		t.Fatalf("run without step-up: %d %v", r.Status, r.Body)
	}
}

func TestPrivacyReportEndpoints(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	r := c.do("GET", "/api/v1/privacy-report?lang=de", nil)
	if r.Status != 200 {
		t.Fatalf("report: %d %v", r.Status, r.Body)
	}
	rep, _ := r.Body["report"].(map[string]any)
	if rep["schema"] != "privacy-report/1" || rep["installation"] != "https://backup.example.net" {
		t.Fatalf("report: %v", rep)
	}
	if n, _ := rep["notices"].(map[string]any); len(n["unclassified"].([]any)) != 0 {
		t.Fatalf("unclassified: %v", n["unclassified"])
	}
	if l, _ := r.Body["labels"].(map[string]any); l["type.content"] != "Inhaltsdaten" {
		t.Fatalf("labels: %v", l["type.content"])
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/privacy-report/markdown?lang=en", nil)
	req.AddCookie(c.cookie)
	req.Header.Set("X-CBM-Request", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(string(body), "# Privacy report\n") ||
		!strings.Contains(res.Header.Get("Content-Disposition"), `filename="datenschutzbericht-cloud-backup-manager-`) {
		t.Fatalf("markdown: %d %s %q", res.StatusCode, res.Header.Get("Content-Disposition"), body[:min(len(body), 80)])
	}
	c.do("POST", "/api/v1/users", map[string]any{"username": "viewer1", "display_name": "Viewer", "role": "viewer", "password": "viewer password 1"})
	viewer, _ := e.login("viewer1", "viewer password 1")
	viewer.do("POST", "/api/v1/account/password", map[string]any{"current_password": "viewer password 1", "new_password": "viewer password 2"})
	if r := viewer.do("GET", "/api/v1/privacy-report", nil); r.Status != http.StatusForbidden {
		t.Fatalf("viewer access: %d", r.Status)
	}
}
