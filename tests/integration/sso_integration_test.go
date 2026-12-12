//go:build integration

package integration

import (
	"bytes"
	"cloudbackupmanager/internal/netguard"
	"cloudbackupmanager/internal/sso"
	"context"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/docker"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/httpapi"
	"cloudbackupmanager/internal/identity"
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

const ssoApp = "http://localhost:18091"

type realmInfo struct {
	Issuer       string            `json:"issuer"`
	ClientSecret string            `json:"client_secret"`
	Users        map[string]string `json:"users"`
	Groups       map[string]string `json:"groups"`
	Client       string            `json:"client"`
	Roles        map[string]string `json:"roles"`
}

// browser follows redirects and keeps cookies like a web browser.
type browser struct {
	t    *testing.T
	c    *http.Client
	csrf string
}

func newBrowser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, c: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

var formAction = regexp.MustCompile(`<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"`)

// get loads a URL; if the Keycloak login form appears it signs in.
func (b *browser) login(start, user string) *url.URL {
	b.t.Helper()
	resp, err := b.c.Get(start)
	if err != nil {
		b.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if m := formAction.FindSubmatch(body); m != nil {
		resp, err = b.c.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {user}, "password": {"Test-Pass-1"}})
		if err != nil {
			b.t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return resp.Request.URL
}

func (b *browser) api(method, path string, body any) (int, map[string]any) {
	b.t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, ssoApp+path, r)
	req.Header.Set("X-CBM-Request", "1")
	req.Header.Set("Content-Type", "application/json")
	if b.csrf != "" {
		req.Header.Set("X-CSRF-Token", b.csrf)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func (b *browser) session() map[string]any {
	_, m := b.api("GET", "/api/v1/auth/session", nil)
	if tok, _ := m["csrf_token"].(string); tok != "" {
		b.csrf = tok
	}
	return m
}

func kcAdmin(t *testing.T, kc, method, path string, body any) int {
	t.Helper()
	code, _ := kcAdminBody(t, kc, method, path, body)
	return code
}

func kcAdminBody(t *testing.T, kc, method, path string, body any) (int, []byte) {
	t.Helper()
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin"}}
	resp, err := http.PostForm(kc+"/realms/master/protocol/openid-connect/token", form)
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	json.NewDecoder(resp.Body).Decode(&tok)
	resp.Body.Close()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, kc+"/admin/realms/cbm-test"+path, r)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, raw
}

// TestSingleSignOn runs the OpenID Connect sign-in against a real Keycloak
// (CBM_KEYCLOAK_URL, admin/admin): account creation, rules, directory,
// re-authentication, logout, session checks and back-channel logout.
func TestSingleSignOn(t *testing.T) {
	kc := os.Getenv("CBM_KEYCLOAK_URL")
	if kc == "" {
		t.Skip("CBM_KEYCLOAK_URL not set")
	}
	out, err := exec.Command("python3", "../e2e/keycloak_realm.py", kc, ssoApp).Output()
	if err != nil {
		t.Fatalf("realm setup: %v", err)
	}
	var realm realmInfo
	json.Unmarshal(out, &realm)

	testutil.FastArgon2(t)
	db := testutil.DB(t)
	cfg := config.Config{DataDir: t.TempDir(), DefaultTimezone: "UTC", InsecureCookies: true}
	st, _ := settings.Load(context.Background(), db, cfg)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	box := testutil.Box(t)
	us := users.NewStore(db)
	rec := audit.NewRecorder(db, log)
	priv := privsession.NewStore(func() (time.Duration, time.Duration) { return time.Hour, 4 * time.Hour })
	d := httpapi.Deps{Config: cfg, DB: db, Log: log, Box: box, Settings: st, Users: us, Sessions: auth.NewSessionStore(db),
		Throttle: auth.NewThrottle(db), Recovery: auth.NewRecoveryCodes(db, box), Passkeys: auth.NewPasskeys(db, us),
		Audit: rec, Servers: servers.NewService(servers.NewStore(db, box), priv, rec, log), Priv: priv, Jobs: jobs.NewStore(db),
		Docker: docker.NewStore(db), Keys: repokeys.New(db, box), SchemaVersion: 1, Started: time.Now()}
	d.Engine = engine.New(engine.NewStore(db), d.Jobs, d.Servers, repo.New(t.TempDir()), rec, st, log)
	d.Notifier = notify.New(db, st, box, log)
	// Outgoing calls go through the address guard as in the server.
	guard := netguard.New(nil)
	d.SSO = sso.New(st, box, db, log)
	d.SSO.HTTP = guard.Client(15 * time.Second)
	d.Identity = identity.New(st, us, d.Sessions, priv, rec, d.SSO, log)
	l, err := net.Listen("tcp", "127.0.0.1:18091")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: httpapi.New(d)}
	go srv.Serve(l)
	defer srv.Close()

	admin := newBrowser(t)
	if code, m := admin.api("POST", "/api/v1/setup", map[string]any{"username": "admin", "display_name": "Admin", "password": "correct horse battery",
		"external_url": ssoApp, "timezone": "UTC", "language": "en"}); code != 200 {
		t.Fatalf("setup: %d %v", code, m)
	}
	admin.session()
	ssoCfg := map[string]any{"enabled": true, "provider": "keycloak", "keycloak_server": kc, "keycloak_realm": "cbm-test",
		"client_id": "cbm", "client_secret": realm.ClientSecret, "auto_redirect": false, "auto_create": true, "link_by_email": true,
		"provider_logout": true, "directory": true,
		"rules": []map[string]any{
			{"type": "group", "value": "/Company/IT", "id": realm.Groups["IT"], "subgroups": true, "role": "viewer"},
			{"type": "role", "value": "backup-admin", "role": "administrator"},
			{"type": "role", "value": "backup-operator", "role": "operator"},
		}}
	// Saving is not activating: the identity provider runs on this machine
	// and is refused until loopback targets are allowed (development
	// switch), so the check fails and the binding stays inactive.
	code, m := admin.api("PATCH", "/api/v1/settings/sso", ssoCfg)
	act, _ := m["sso_activation"].(map[string]any)
	if code != 200 || act["result"] != "not_activated" || act["reason"] != "check_failed" || m["sso"].(map[string]any)["status"] != "inactive" {
		t.Fatalf("activation with failing check: %d %v", code, m)
	}
	if st.Get().SSO.Issuer != realm.Issuer {
		t.Fatalf("issuer not derived: %q", st.Get().SSO.Issuer)
	}
	if s := newBrowser(t).session(); s["sso"] != nil {
		t.Fatalf("inactive binding offered at the login: %v", s["sso"])
	}
	guard.AllowLoopback = true
	// Groups and roles can be read before the binding is active.
	if code, m := admin.api("POST", "/api/v1/sso/directory", ssoCfg); code != 200 || len(m["entries"].([]any)) == 0 || len(m["warnings"].([]any)) != 0 {
		t.Fatalf("directory of inactive settings: %d %v", code, m)
	}
	code, m = admin.api("POST", "/api/v1/sso/check", map[string]any{})
	chk, _ := m["check"].(map[string]any)
	if code != 200 || chk["ok"] != true || chk["client_auth"] != true {
		t.Fatalf("check: %d %v", code, m)
	}
	code, m = admin.api("PATCH", "/api/v1/settings/sso", map[string]any{"enabled": true})
	if act, _ := m["sso_activation"].(map[string]any); code != 200 || act["result"] != "active" || m["sso"].(map[string]any)["status"] != "active" {
		t.Fatalf("activation: %d %v", code, m)
	}
	if _, m := admin.api("GET", "/api/v1/settings", nil); m["sso"].(map[string]any)["has_client_secret"] != true {
		t.Fatalf("secret not stored: %v", m["sso"])
	}

	// Test sign-in: shows what a sign-in would result in, without signing
	// in or creating an account.
	if u := admin.login(ssoApp+"/auth/oidc/login?purpose=test", "alice"); u.Path != "/auth/done" || u.Query().Get("result") != "test" {
		t.Fatalf("test sign-in landed at %s", u)
	}
	code, m = admin.api("GET", "/api/v1/sso/test", nil)
	tr, _ := m["result"].(map[string]any)
	if code != 200 || tr == nil || tr["role"] != "administrator" || tr["account"].(map[string]any)["action"] != "create" ||
		!strings.Contains(strings.Join(anyStrings(tr["groups"]), ","), "/Company/IT") {
		t.Fatalf("test result: %d %v", code, m)
	}
	if s := admin.session(); s["user"].(map[string]any)["username"] != "admin" {
		t.Fatalf("test sign-in replaced the session: %v", s["user"])
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM identity_links`).Scan(&n)
	if n != 0 {
		t.Fatalf("test sign-in linked accounts: %d", n)
	}
	// A local account with the verified e-mail address of dave is linked at
	// his first sign-in; the emergency administrator never is.
	code, m = admin.api("POST", "/api/v1/users", map[string]any{"username": "dsupport", "display_name": "D. Support", "role": "viewer",
		"password": "another long password", "email": "dave@example.org"})
	if code != 201 && code != 200 {
		t.Fatalf("create local user: %d %v", code, m)
	}
	localID := m["id"].(string)
	if code, m := admin.api("PATCH", "/api/v1/users/"+localID, map[string]any{"emergency": true}); code != 409 || m["error"].(map[string]any)["code"] != "EMERGENCY_NOT_ELIGIBLE" {
		t.Fatalf("viewer as emergency admin: %d %v", code, m)
	}

	// Directory: groups (with subgroups) and client roles of the realm.
	code, m = admin.api("GET", "/api/v1/sso/directory", nil)
	have := map[string]bool{}
	for _, e := range m["entries"].([]any) {
		x := e.(map[string]any)
		have[x["type"].(string)+":"+x["value"].(string)] = true
	}
	if code != 200 || !have["group:/Company/IT/Support"] || !have["role:backup-admin"] || len(m["warnings"].([]any)) != 0 {
		t.Fatalf("directory: %d %v", code, m)
	}

	// alice: IT group (viewer) and the client role backup-admin → administrator.
	alice := newBrowser(t)
	if u := alice.login(ssoApp+"/auth/oidc/login?return=/jobs", "alice"); u.Path != "/jobs" {
		t.Fatalf("alice landed at %s", u)
	}
	s := alice.session()
	user := s["user"].(map[string]any)
	if s["authenticated"] != true || user["role"] != "administrator" || user["sso"] != true || user["display_name"] != "Alice Admin" || user["username"] != "alice" {
		t.Fatalf("alice session: %v", s)
	}
	// Local password functions are not available for the account.
	if code, m := alice.api("POST", "/api/v1/account/password", map[string]string{"current_password": "x", "new_password": "y"}); code != 409 || m["error"].(map[string]any)["code"] != "SSO_MANAGED" {
		t.Fatalf("password change of sso account: %d %v", code, m)
	}
	// dave: only the subgroup → viewer; bob: client role of his group →
	// operator; carol: refused.
	dave := newBrowser(t)
	dave.login(ssoApp+"/auth/oidc/login", "dave")
	if u := dave.session()["user"].(map[string]any); u["role"] != "viewer" || u["username"] != "dsupport" || u["sso"] != true || u["display_name"] != "Dave Support" {
		t.Fatalf("dave (linked by e-mail): %v", u)
	}
	bob := newBrowser(t)
	bob.login(ssoApp+"/auth/oidc/login", "bob")
	if r := bob.session()["user"].(map[string]any)["role"]; r != "operator" {
		t.Fatalf("bob: %v", r)
	}
	carol := newBrowser(t)
	if u := carol.login(ssoApp+"/auth/oidc/login", "carol"); u.Query().Get("sso_error") != "SSO_NO_ACCESS" {
		t.Fatalf("carol: %s", u)
	}
	if carol.session()["authenticated"] == true {
		t.Fatal("carol signed in")
	}
	db.QueryRow(`SELECT COUNT(*) FROM identity_links`).Scan(&n)
	if n != 3 {
		t.Fatalf("linked accounts: %d", n)
	}
	db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	if n != 4 {
		t.Fatalf("accounts: %d", n)
	}

	// Re-authentication: a fresh sign-in at the provider (prompt=login).
	if u := alice.login(ssoApp+"/auth/oidc/login?purpose=stepup", "alice"); u.Path != "/auth/done" || u.Query().Get("result") != "ok" {
		t.Fatalf("step-up: %s", u)
	}
	if alice.session()["step_up_valid"] != true {
		t.Fatal("step-up not recorded")
	}

	// A group renamed at the provider keeps its rule (found by ID).
	if c := kcAdmin(t, kc, "PUT", "/groups/"+realm.Groups["IT"], map[string]string{"name": "IT-Team"}); c != 204 {
		t.Fatalf("rename group: %d", c)
	}
	admin.api("GET", "/api/v1/sso/directory?refresh=1", nil)
	if r := st.Get().SSO.Rules[0]; r.Value != "/Company/IT-Team" {
		t.Fatalf("rule not renamed: %+v", r)
	}

	// Back-channel logout: ending dave's sessions at the provider ends
	// them here immediately.
	if c := kcAdmin(t, kc, "POST", "/users/"+realm.Users["dave"]+"/logout", nil); c != 204 {
		t.Fatalf("keycloak logout: %d", c)
	}
	if dave.session()["authenticated"] == true {
		t.Fatal("back-channel logout did not end dave's session")
	}

	// Periodic check: a disabled account and a removed permission end the
	// session at the next check; a changed role is applied.
	httpapi.SSOCheckInterval = 0
	defer func() { httpapi.SSOCheckInterval = 5 * time.Minute }()
	kcAdmin(t, kc, "PUT", "/users/"+realm.Users["bob"], map[string]any{"enabled": false})
	if bob.session()["authenticated"] == true {
		t.Fatal("disabled account still signed in")
	}
	kcAdmin(t, kc, "DELETE", "/users/"+realm.Users["alice"]+"/role-mappings/clients/"+realm.Client, []map[string]string{{"id": realm.Roles["backup-admin"], "name": "backup-admin"}})
	if r := alice.session()["user"].(map[string]any)["role"]; r != "viewer" {
		t.Fatalf("role change not applied: %v", r)
	}
	kcAdmin(t, kc, "DELETE", "/users/"+realm.Users["alice"]+"/groups/"+realm.Groups["IT"], nil)
	if alice.session()["authenticated"] == true {
		t.Fatal("alice still signed in without permission")
	}
	kcAdmin(t, kc, "PUT", "/users/"+realm.Users["alice"]+"/groups/"+realm.Groups["IT"], nil)
	alice = newBrowser(t)
	alice.login(ssoApp+"/auth/oidc/login", "alice")
	if alice.session()["authenticated"] != true {
		t.Fatal("alice cannot sign in again")
	}

	// Logout ends the provider session too (RP-initiated logout).
	httpapi.SSOCheckInterval = 5 * time.Minute
	code, m = alice.api("POST", "/api/v1/auth/logout", nil)
	redirect, _ := m["redirect"].(string)
	if code != 200 || !strings.HasPrefix(redirect, realm.Issuer+"/protocol/openid-connect/logout?") || !strings.Contains(redirect, "id_token_hint=") {
		t.Fatalf("logout: %d %v", code, m)
	}
	resp, err := alice.c.Get(redirect)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Request.URL.String() != ssoApp+"/logged-out" {
		t.Fatalf("after provider logout: %s", resp.Request.URL)
	}

	// Bindings migrated from earlier versions keep their registered
	// addresses until the operator switches.
	st.UpdateSSO(context.Background(), func(x *settings.SSO) { x.LegacyPaths = true })
	d.SSO.ResetProvider()
	legacy := newBrowser(t)
	if u := legacy.login(ssoApp+"/api/v1/auth/oidc/start?return=/jobs", "alice"); u.Path != "/jobs" || legacy.session()["authenticated"] != true {
		t.Fatalf("sign-in on the earlier addresses: %s", u)
	}
	if code, m := admin.api("POST", "/api/v1/sso/switch-paths", map[string]any{}); code != 200 || st.Get().SSO.LegacyPaths {
		t.Fatalf("switch paths: %d %v", code, m)
	}

	// Pre-created accounts: a new member of a mapped group is offered
	// with its permission; already linked and disabled accounts are not
	// created again.
	if c := kcAdmin(t, kc, "POST", "/users", map[string]any{"username": "erin", "enabled": true, "firstName": "Erin", "lastName": "Early",
		"email": "erin@example.org", "emailVerified": true}); c != 201 {
		t.Fatalf("create erin: %d", c)
	}
	_, raw := kcAdminBody(t, kc, "GET", "/users?username=erin&exact=true", nil)
	var found []struct {
		ID string `json:"id"`
	}
	json.Unmarshal(raw, &found)
	if len(found) != 1 {
		t.Fatalf("erin not found: %s", raw)
	}
	erinID := found[0].ID
	kcAdmin(t, kc, "PUT", "/users/"+erinID+"/groups/"+realm.Groups["Sales"], nil)
	code, m = admin.api("POST", "/api/v1/sso/precreate/preview", map[string]any{})
	byName := map[string]map[string]any{}
	if items, ok := m["items"].([]any); ok {
		for _, it := range items {
			x := it.(map[string]any)
			byName[x["name"].(string)] = x
		}
	}
	if code != 200 || byName["Erin Early"]["status"] != "new" || byName["Erin Early"]["role"] != "operator" ||
		byName["Alice Admin"]["status"] != "exists" || byName["Bob Operator"] != nil || byName["Carol Nobody"] != nil {
		t.Fatalf("pre-create preview: %d %v", code, m)
	}
	code, m = admin.api("POST", "/api/v1/sso/precreate", map[string]any{"subjects": []string{erinID}})
	if code != 200 || m["created"].(float64) != 1 {
		t.Fatalf("pre-create: %d %v", code, m)
	}
	erin, err := us.GetByOIDC(context.Background(), users.ProviderID, erinID)
	if err != nil || erin.Role != "operator" || erin.Email != "erin@example.org" || erin.DisplayName != "Erin Early" || erin.PasswordHash != "" {
		t.Fatalf("pre-created account: %+v %v", erin, err)
	}

	// Orphaned accounts: deleted at the provider or without a matching
	// rule; back in the group means restored.
	kcAdmin(t, kc, "DELETE", "/users/"+erinID, nil)
	kcAdmin(t, kc, "DELETE", "/users/"+realm.Users["dave"]+"/groups/"+realm.Groups["Support"], nil)
	code, m = admin.api("POST", "/api/v1/sso/sync", map[string]any{})
	if code != 200 || m["result"].(map[string]any)["orphaned"].(float64) != 2 {
		t.Fatalf("sync: %d %v", code, m)
	}
	code, m = admin.api("GET", "/api/v1/sso/orphans", nil)
	reasons := map[string]string{}
	for _, it := range m["items"].([]any) {
		x := it.(map[string]any)
		reasons[x["username"].(string)] = x["reason"].(string)
	}
	if code != 200 || reasons["erin"] != "deleted" || reasons["dsupport"] != "no_mapping" || len(reasons) != 2 {
		t.Fatalf("orphans: %d %v", code, m)
	}
	kcAdmin(t, kc, "PUT", "/users/"+realm.Users["dave"]+"/groups/"+realm.Groups["Support"], nil)
	if code, m := admin.api("GET", "/api/v1/sso/orphans?refresh=1", nil); code != 200 || len(m["items"].([]any)) != 1 {
		t.Fatalf("orphans after restore: %d %v", code, m)
	}
	if code, m := admin.api("POST", "/api/v1/sso/orphans/delete", map[string]any{"ids": []string{erin.ID, localID}}); code != 200 || m["deleted"].(float64) != 1 {
		t.Fatalf("delete orphans: %d %v", code, m)
	}
	if _, err := us.Get(context.Background(), localID); err != nil {
		t.Fatal("a linked account that is not orphaned was deleted")
	}
	// Automatic deletion after the period.
	bobUser, _ := us.GetByOIDC(context.Background(), users.ProviderID, realm.Users["bob"])
	d.Identity.MarkOrphaned(context.Background(), bobUser, users.OrphanDeleted)
	if n, _ := d.Identity.AutoDelete(context.Background()); n != 0 {
		t.Fatal("deleted without automatic deletion")
	}
	st.UpdateSSO(context.Background(), func(x *settings.SSO) { x.OrphanAutoDelete, x.OrphanDeleteDays = true, 1 })
	if n, _ := d.Identity.AutoDelete(context.Background()); n != 0 {
		t.Fatal("deleted before the period")
	}
	db.Exec(`UPDATE users SET orphaned_since = '2000-01-01T00:00:00Z' WHERE id = ?`, bobUser.ID)
	if n, _ := d.Identity.AutoDelete(context.Background()); n != 1 {
		t.Fatal("not deleted after the period")
	}

	// Local accounts keep working; SSO users cannot use the password login.
	local := newBrowser(t)
	if code, _ := local.api("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": ""}); code != 401 {
		t.Fatalf("password login of sso account: %d", code)
	}
	if code, _ := local.api("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "correct horse battery"}); code != 200 {
		t.Fatalf("local admin: %d", code)
	}
	// A forged back-channel request is refused.
	for _, path := range []string{"/auth/oidc/backchannel-logout", "/api/v1/auth/oidc/backchannel-logout"} {
		resp, _ = http.PostForm(ssoApp+path, url.Values{"logout_token": {"eyJhbGciOiJub25lIn0.e30."}})
		if resp.StatusCode != 400 {
			t.Fatalf("forged logout token at %s: %d", path, resp.StatusCode)
		}
	}
}

func anyStrings(v any) []string {
	out := []string{}
	if l, ok := v.([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}
