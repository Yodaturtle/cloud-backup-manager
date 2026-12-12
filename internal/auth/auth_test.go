package auth_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/testutil"
	"cloudbackupmanager/internal/users"
)

func TestPasswordHashProductionParameters(t *testing.T) {
	h, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected hash parameters: %s", h)
	}
	if !auth.VerifyPassword("correct horse battery staple", h) {
		t.Fatal("verification failed")
	}
	if auth.VerifyPassword("wrong", h) {
		t.Fatal("wrong password accepted")
	}
}

func TestVerifyPasswordRejectsMalformed(t *testing.T) {
	for _, h := range []string{"", "$argon2i$v=19$m=1,t=1,p=1$AAAA$AAAA", "$argon2id$v=19$m=0,t=1,p=1$AAAA$AAAA", "plain"} {
		if auth.VerifyPassword("x", h) {
			t.Fatalf("accepted %q", h)
		}
	}
	if auth.VerifyPassword(strings.Repeat("a", auth.MaxPasswordBytes+1), "$argon2id$v=19$m=1,t=1,p=1$AAAA$AAAA") {
		t.Fatal("oversized password accepted")
	}
}

func TestPasswordPolicy(t *testing.T) {
	cases := []struct {
		pw, user string
		ok       bool
	}{
		{"short", "u", false},
		{"twelve chars", "admin", true},
		{"administrator", "Administrator", false},
		{"äöüäöüäöüäöü", "u", true}, // counted in characters, not bytes
		{strings.Repeat("a", 1025), "u", false},
		{"invalid\xffutf8xx", "u", false},
	}
	for _, c := range cases {
		err := auth.CheckPasswordPolicy(c.pw, c.user, 12)
		if (err == nil) != c.ok {
			t.Errorf("%q: got err=%v, want ok=%v", c.pw, err, c.ok)
		}
	}
}

func newUser(t *testing.T, s *users.Store, name, role string) *users.User {
	t.Helper()
	u := &users.User{ID: ids.New(), Username: name, DisplayName: name, PasswordHash: "x", Role: role, Enabled: true}
	if err := s.Create(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSessionsLifecycle(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	us := users.NewStore(db)
	u := newUser(t, us, "alice", users.RoleViewer)
	st := auth.NewSessionStore(db)
	p := auth.SessionPolicy{Idle: time.Hour, Absolute: 24 * time.Hour}
	token, sess, err := st.Create(ctx, u.ID, "password", "192.0.2.1", "test", p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.Lookup(ctx, token, p)
	if err != nil || got.ID != sess.ID || got.CSRFToken == "" {
		t.Fatalf("lookup: %v %+v", err, got)
	}
	var stored []byte
	db.QueryRow(`SELECT token_hash FROM web_sessions WHERE id = ?`, sess.ID).Scan(&stored)
	if strings.Contains(string(stored), token) {
		t.Fatal("token stored in clear")
	}
	if _, err := st.Lookup(ctx, token+"x", p); err == nil {
		t.Fatal("modified token accepted")
	}
	// Idle timeout.
	db.Exec(`UPDATE web_sessions SET last_seen_at = ? WHERE id = ?`, dbtime.Format(time.Now().Add(-2*time.Hour)), sess.ID)
	if _, err := st.Lookup(ctx, token, p); err == nil {
		t.Fatal("idle session accepted")
	}
	// Absolute timeout uses the current (tightened) policy.
	token, sess, _ = st.Create(ctx, u.ID, "password", "", "", p)
	db.Exec(`UPDATE web_sessions SET created_at = ? WHERE id = ?`, dbtime.Format(time.Now().Add(-3*time.Hour)), sess.ID)
	if _, err := st.Lookup(ctx, token, auth.SessionPolicy{Idle: time.Hour, Absolute: 2 * time.Hour}); err == nil {
		t.Fatal("session beyond absolute timeout accepted")
	}
	// Disabled users have no valid sessions.
	token, _, _ = st.Create(ctx, u.ID, "password", "", "", p)
	u.Enabled = false
	if err := us.Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Lookup(ctx, token, p); err == nil {
		t.Fatal("session of disabled user accepted")
	}
}

func TestThrottleLocksAfterFailures(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	th := auth.NewThrottle(db)
	p := auth.ThrottlePolicy{MaxFailures: 3, Window: time.Minute}
	for i := 0; i < 3; i++ {
		ok, _, err := th.Allowed(ctx, "192.0.2.10", "bob")
		if err != nil || !ok {
			t.Fatalf("attempt %d blocked early", i)
		}
		th.Fail(ctx, "192.0.2.10", "bob", p)
	}
	ok, until, _ := th.Allowed(ctx, "192.0.2.10", "bob")
	if ok || until.Before(time.Now()) {
		t.Fatal("expected lock")
	}
	if ok, _, _ := th.Allowed(ctx, "192.0.2.11", "bob"); !ok {
		t.Fatal("other address must not be locked by the pair counter")
	}
	if ok, _, _ := th.Allowed(ctx, "192.0.2.10", "carol"); !ok {
		t.Fatal("other user from same address must not be locked below the address limit")
	}
}

func TestRecoveryCodes(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	u := newUser(t, users.NewStore(db), "alice", users.RoleAdministrator)
	rc := auth.NewRecoveryCodes(db, testutil.Box(t))
	codes, err := rc.Regenerate(ctx, db, u.ID)
	if err != nil || len(codes) != auth.RecoveryCodeCount {
		t.Fatalf("regenerate: %v %d", err, len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if seen[c] {
			t.Fatal("duplicate code")
		}
		seen[c] = true
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM recovery_codes WHERE code_hash LIKE ?`, "%"+codes[0]+"%").Scan(&n)
	if n != 0 {
		t.Fatal("code stored in clear")
	}
	// Codes are accepted case-insensitively and without separators, once.
	lower := strings.ToLower(strings.ReplaceAll(codes[0], "-", ""))
	if ok, _ := rc.Redeem(ctx, u.ID, lower); !ok {
		t.Fatal("normalized code rejected")
	}
	if ok, _ := rc.Redeem(ctx, u.ID, codes[0]); ok {
		t.Fatal("code accepted twice")
	}
	if left, _ := rc.Remaining(ctx, u.ID); left != auth.RecoveryCodeCount-1 {
		t.Fatalf("remaining = %d", left)
	}
	fresh, _ := rc.Regenerate(ctx, db, u.ID)
	if ok, _ := rc.Redeem(ctx, u.ID, codes[1]); ok {
		t.Fatal("old code valid after regeneration")
	}
	if ok, _ := rc.Redeem(ctx, u.ID, fresh[0]); !ok {
		t.Fatal("new code rejected")
	}
}

func TestPasskeyRegistrationName(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	us := users.NewStore(db)
	u := newUser(t, us, "alice", users.RoleViewer)
	pk := auth.NewPasskeys(db, us)
	add := func(name string) {
		if _, err := db.Exec(`INSERT INTO passkeys(id, user_id, credential_id, credential_json, name, created_at) VALUES (?, ?, ?, '{}', ?, ?)`,
			ids.New(), u.ID, []byte(ids.New()), name, dbtime.Format(time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	check := func(in, want string) {
		t.Helper()
		got, err := pk.RegistrationName(ctx, u.ID, in)
		if err != nil || got != want {
			t.Fatalf("RegistrationName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	check("  Laptop ", "Laptop")
	check("", "Passkey 1")
	check("   ", "Passkey 1")
	add("Passkey 1")
	check("", "Passkey 2")
	add("Passkey 3")
	check("", "Passkey 4")
	long := strings.Repeat("ä", 90)
	check(long, strings.Repeat("ä", 80))
}
