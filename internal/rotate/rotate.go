// Package rotate verifies that the configured master key belongs to the
// database and re-wraps all secrets for a new master key (offline command
// "rotate-master-key").
package rotate

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/transport"
)

const (
	checkKey     = "master_key_check"
	checkContext = "master-key-check"
	checkPlain   = "cloud-backup-manager master key check"
)

type secretField struct{ name, context string }

// settingsSecrets lists every encrypted value inside settings sections
// with its encryption context.
var settingsSecrets = []struct {
	section string
	fields  []secretField
}{
	{"mail", []secretField{{"smtp_password_enc", "smtp-password"}, {"app_secret_enc", "smtp-oauth-secret"},
		{"account_secret_enc", "mail-account-secret"}, {"account_refresh_enc", "mail-account-refresh"}}},
	{"sso", []secretField{{"client_secret_enc", "oidc-client-secret"}}},
	// Sections written by earlier versions.
	{"notifications", []secretField{{"password_enc", "smtp-password"}, {"oauth_secret_enc", "smtp-oauth-secret"}}},
}

// ErrWrongKey means the master key cannot decrypt this database.
var ErrWrongKey = errors.New("the master key does not match this database (wrong or replaced key file)")

type checkValue struct {
	Sealed string `json:"sealed"`
	KeyID  string `json:"key_id"`
}

// EnsureKeyCheck verifies the key check record or creates it on first
// start. Starting with a different key fails early instead of producing
// undecryptable credentials later.
func EnsureKeyCheck(ctx context.Context, db *sql.DB, box *cryptobox.Box) error {
	var raw string
	err := db.QueryRowContext(ctx, `SELECT value_json FROM settings WHERE key = ?`, checkKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return writeCheck(ctx, db, box)
	}
	if err != nil {
		return err
	}
	var v checkValue
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return err
	}
	ct, err := hex.DecodeString(v.Sealed)
	if err != nil {
		return err
	}
	if pt, err := box.Open(ct, checkContext); err != nil || string(pt) != checkPlain {
		return fmt.Errorf("%w; expected key ID %s, configured key ID %s", ErrWrongKey, v.KeyID, box.KeyID())
	}
	return nil
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func writeCheck(ctx context.Context, db execer, box *cryptobox.Box) error {
	raw, _ := json.Marshal(checkValue{Sealed: hex.EncodeToString(box.Seal([]byte(checkPlain), checkContext)), KeyID: box.KeyID()})
	_, err := db.ExecContext(ctx, `INSERT INTO settings(key, value_json, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`, checkKey, string(raw), dbtime.Now())
	return err
}

// Report summarizes a rotation.
type Report struct {
	TransportKey    bool `json:"transport_key"`
	ServerSecrets   int  `json:"server_secrets"`
	RepositoryKeys  int  `json:"repository_keys"`
	SettingsSecrets int  `json:"settings_secrets"`
	QueuedMails     int  `json:"queued_mails"`
	RecoveryCodes   int  `json:"recovery_codes_removed"`
	SessionsRemoved int  `json:"sessions_removed"`
}

var serverColumns = []string{"encrypted_password", "encrypted_private_key", "encrypted_key_passphrase"}

// serverFields are the context names used by servers.Store for the columns.
var serverFields = map[string]string{"encrypted_password": "password", "encrypted_private_key": "private_key",
	"encrypted_key_passphrase": "key_passphrase"}

// Rotate re-wraps every secret from oldBox to newBox in one transaction.
// Recovery codes are keyed hashes of codes that are not stored, so they
// cannot be carried over and are removed (users generate new ones);
// sessions are ended.
func Rotate(ctx context.Context, db *sql.DB, oldBox, newBox *cryptobox.Box) (*Report, error) {
	if err := EnsureKeyCheck(ctx, db, oldBox); err != nil {
		return nil, fmt.Errorf("the current key is not the key of this database: %w", err)
	}
	rep := &Report{}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Server credentials (context "server:<id>:<field>" in servers.Store).
	type sealed struct {
		id, col string
		ct      []byte
	}
	var items []sealed
	rows, err := tx.QueryContext(ctx, `SELECT id, encrypted_password, encrypted_private_key, encrypted_key_passphrase FROM servers`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var a, b, c []byte
		if err := rows.Scan(&id, &a, &b, &c); err != nil {
			rows.Close()
			return nil, err
		}
		for i, ct := range [][]byte{a, b, c} {
			if len(ct) > 0 {
				items = append(items, sealed{id, serverColumns[i], ct})
			}
		}
	}
	rows.Close()
	for _, it := range items {
		context := serverContext(it.id, serverFields[it.col])
		pt, err := oldBox.Open(it.ct, context)
		if err != nil {
			return nil, fmt.Errorf("server %s: %s cannot be decrypted with the current key", it.id, it.col)
		}
		ct := newBox.Seal(pt, context)
		cryptobox.Zero(pt)
		if _, err := tx.ExecContext(ctx, `UPDATE servers SET `+it.col+` = ? WHERE id = ?`, ct, it.id); err != nil {
			return nil, err
		}
		rep.ServerSecrets++
	}

	// Repository keys.
	type wrapped struct{ job, hex string }
	var keys []wrapped
	rows, err = tx.QueryContext(ctx, `SELECT job_id, wrapped_key FROM job_keys`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var w wrapped
		rows.Scan(&w.job, &w.hex)
		keys = append(keys, w)
	}
	rows.Close()
	for _, k := range keys {
		ct, err := hex.DecodeString(k.hex)
		if err != nil {
			return nil, err
		}
		pt, err := oldBox.Open(ct, "repository-key:"+k.job)
		if err != nil {
			return nil, fmt.Errorf("repository key of job %s cannot be decrypted with the current key", k.job)
		}
		nw := hex.EncodeToString(newBox.Seal(pt, "repository-key:"+k.job))
		cryptobox.Zero(pt)
		if _, err := tx.ExecContext(ctx, `UPDATE job_keys SET wrapped_key = ? WHERE job_id = ?`, nw, k.job); err != nil {
			return nil, err
		}
		rep.RepositoryKeys++
	}

	// Secrets inside settings sections.
	for _, sec := range settingsSecrets {
		var raw string
		if err := tx.QueryRowContext(ctx, `SELECT value_json FROM settings WHERE key = ?`, sec.section).Scan(&raw); err != nil {
			continue
		}
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &m) != nil {
			continue
		}
		changed := false
		for _, fld := range sec.fields {
			var enc string
			json.Unmarshal(m[fld.name], &enc)
			if enc == "" {
				continue
			}
			ct, err := hex.DecodeString(enc)
			if err != nil {
				return nil, err
			}
			pt, err := oldBox.Open(ct, fld.context)
			if err != nil {
				return nil, fmt.Errorf("%s.%s cannot be decrypted with the current key", sec.section, fld.name)
			}
			m[fld.name], _ = json.Marshal(hex.EncodeToString(newBox.Seal(pt, fld.context)))
			cryptobox.Zero(pt)
			changed = true
			rep.SettingsSecrets++
		}
		if changed {
			out, _ := json.Marshal(m)
			if _, err := tx.ExecContext(ctx, `UPDATE settings SET value_json = ?, updated_at = ? WHERE key = ?`, string(out), dbtime.Now(), sec.section); err != nil {
				return nil, err
			}
		}
	}

	// Queued mail.
	rows, err = tx.QueryContext(ctx, `SELECT log_id, payload_enc FROM mail_queue`)
	if err != nil {
		return nil, err
	}
	type queued struct {
		id  string
		enc []byte
	}
	var queue []queued
	for rows.Next() {
		var q queued
		if err := rows.Scan(&q.id, &q.enc); err != nil {
			rows.Close()
			return nil, err
		}
		queue = append(queue, q)
	}
	rows.Close()
	for _, q := range queue {
		pt, err := oldBox.Open(q.enc, "mail-queue")
		if err != nil {
			return nil, errors.New("a queued mail cannot be decrypted with the current key")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mail_queue SET payload_enc = ? WHERE log_id = ?`, newBox.Seal(pt, "mail-queue"), q.id); err != nil {
			return nil, err
		}
		cryptobox.Zero(pt)
		rep.QueuedMails++
	}

	// Transport identity (packages from servers are encrypted to it).
	if ok, err := transport.Rewrap(ctx, tx, oldBox, newBox); err != nil {
		return nil, err
	} else {
		rep.TransportKey = ok
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes`)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	rep.RecoveryCodes = int(n)
	if res, err = tx.ExecContext(ctx, `DELETE FROM web_sessions`); err == nil {
		n, _ = res.RowsAffected()
		rep.SessionsRemoved = int(n)
	}
	if err := writeCheck(ctx, tx, newBox); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events (id, created_at, username, source_ip, action, category, entity_type, entity_id, result, metadata_json)
		VALUES (lower(hex(randomblob(16))), ?, 'system', '', 'system.master_key_rotated', 'security', 'system', '', 'success', ?)`,
		dbtime.Now(), fmt.Sprintf(`{"old_key_id":%q,"new_key_id":%q}`, oldBox.KeyID(), newBox.KeyID())); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rep, nil
}

// serverContext must match servers.secretContext.
func serverContext(id, field string) string {
	return "server:" + id + ":" + field
}
