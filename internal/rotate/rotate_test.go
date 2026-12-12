package rotate

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/repokeys"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/testutil"
)

func box(t *testing.T, b byte) *cryptobox.Box {
	x, err := cryptobox.New(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestRotate(t *testing.T) {
	ctx := context.Background()
	db := testutil.DB(t)
	oldBox, newBox := box(t, 1), box(t, 2)
	if err := EnsureKeyCheck(ctx, db, oldBox); err != nil {
		t.Fatal(err)
	}
	// Secrets of every kind.
	st := servers.NewStore(db, oldBox)
	if err := st.Insert(ctx, "s1", servers.Input{Name: "a", Host: "h", SSHPort: 22, Username: "u", AuthType: servers.AuthPassword, Password: "pw-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := repokeys.New(db, oldBox).Create(ctx, "j1"); err != nil {
		t.Fatal(err)
	}
	oldKey, _ := repokeys.New(db, oldBox).JobKey("j1")
	seal := func(v, c string) string { return hex.EncodeToString(oldBox.Seal([]byte(v), c)) }
	db.Exec(`INSERT INTO settings(key, value_json, updated_at) VALUES ('mail', ?, 'x')`,
		`{"mode":"off","smtp_password_enc":"`+seal("smtp-pw", "smtp-password")+`","account_refresh_enc":"`+seal("rt", "mail-account-refresh")+`"}`)
	db.Exec(`INSERT INTO settings(key, value_json, updated_at) VALUES ('sso', ?, 'x')`,
		`{"enabled":false,"client_secret_enc":"`+seal("oidc", "oidc-client-secret")+`","rules":[]}`)
	db.Exec(`INSERT INTO mail_log (id, created_at, updated_at, kind, status) VALUES ('m1', 'x', 'x', 'message', 'queued')`)
	db.Exec(`INSERT INTO mail_queue (log_id, payload_enc, next_attempt_at) VALUES ('m1', ?, 'x')`, oldBox.Seal([]byte("{}"), "mail-queue"))
	db.Exec(`INSERT INTO users (id, username, display_name, password_hash, role, created_at, updated_at) VALUES ('u1', 'a', 'A', 'h', 'administrator', 'x', 'x')`)
	db.Exec(`INSERT INTO recovery_codes (id, user_id, code_hash, created_at) VALUES ('r1', 'u1', x'01', 'x')`)

	// A wrong current key is refused before anything changes.
	if _, err := Rotate(ctx, db, box(t, 3), newBox); err == nil {
		t.Fatal("rotation with a wrong current key accepted")
	}
	rep, err := Rotate(ctx, db, oldBox, newBox)
	if err != nil {
		t.Fatal(err)
	}
	if rep.ServerSecrets != 1 || rep.RepositoryKeys != 1 || rep.RecoveryCodes != 1 || rep.SettingsSecrets != 3 || rep.QueuedMails != 1 {
		t.Fatalf("report: %+v", rep)
	}
	var mailRaw string
	db.QueryRow(`SELECT value_json FROM settings WHERE key = 'mail'`).Scan(&mailRaw)
	var mm map[string]string
	json.Unmarshal([]byte(mailRaw), &mm)
	if ct, _ := hex.DecodeString(mm["smtp_password_enc"]); func() bool { pt, err := newBox.Open(ct, "smtp-password"); return err != nil || string(pt) != "smtp-pw" }() {
		t.Fatal("mail password not rewrapped")
	}
	// Everything opens with the new key and the data key is unchanged.
	creds, err := servers.NewStore(db, newBox).Credentials(ctx, "s1")
	if err != nil || string(creds.Password) != "pw-1" {
		t.Fatalf("server credentials: %v", err)
	}
	newKey, err := repokeys.New(db, newBox).JobKey("j1")
	if err != nil || hex.EncodeToString(newKey) != hex.EncodeToString(oldKey) {
		t.Fatal("repository key changed or unreadable")
	}
	if EnsureKeyCheck(ctx, db, newBox) != nil || EnsureKeyCheck(ctx, db, oldBox) == nil {
		t.Fatal("key check not updated")
	}
}
