package servers

import (
	"context"
	"database/sql"
	"errors"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/sshx"
)

// Store persists servers and encrypts credentials with context binding.
type Store struct {
	db  *sql.DB
	box *cryptobox.Box
}

// NewStore creates a store.
func NewStore(db *sql.DB, box *cryptobox.Box) *Store { return &Store{db: db, box: box} }

func secretContext(id, field string) string { return "server:" + id + ":" + field }

const cols = `id, name, description, host, ssh_port, username, auth_type,
	encrypted_password IS NOT NULL, encrypted_private_key IS NOT NULL, encrypted_key_passphrase IS NOT NULL,
	host_key_type, host_key_fingerprint, host_key_data, host_key_trusted_at, host_key_trusted_by, setup_state, status,
	status_code, status_message, helper_version, helper_status, docker_detected, docker_version, os_name, os_version,
	architecture, kernel, systemd_detected, sudo_detected, clock_drift_seconds, created_at, updated_at, last_seen_at,
	last_health_check_at`

func scanServer(row interface{ Scan(...any) error }) (*Server, error) {
	var s Server
	var trusted, lastSeen, lastHealth sql.NullString
	var created, updated string
	var docker, systemd, sudo sql.NullBool
	var drift sql.NullInt64
	err := row.Scan(&s.ID, &s.Name, &s.Description, &s.Host, &s.SSHPort, &s.Username, &s.AuthType,
		&s.HasPassword, &s.HasPrivateKey, &s.HasKeyPassphrase, &s.HostKeyType, &s.HostKeyFingerprint, &s.hostKeyData,
		&trusted, &s.HostKeyTrustedBy, &s.SetupState, &s.Status, &s.StatusCode, &s.StatusMessage, &s.HelperVersion,
		&s.HelperStatus, &docker, &s.DockerVersion, &s.OSName, &s.OSVersion, &s.Architecture, &s.Kernel, &systemd,
		&sudo, &drift, &created, &updated, &lastSeen, &lastHealth)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	s.HostKeyTrustedAt, s.LastSeenAt, s.LastHealthCheckAt = dbtime.ParseNull(trusted), dbtime.ParseNull(lastSeen), dbtime.ParseNull(lastHealth)
	s.CreatedAt, s.UpdatedAt = dbtime.Parse(created), dbtime.Parse(updated)
	s.DockerDetected, s.SystemdDetected, s.SudoDetected = nullBool(docker), nullBool(systemd), nullBool(sudo)
	if drift.Valid {
		s.ClockDriftSeconds = &drift.Int64
	}
	return &s, nil
}

func nullBool(n sql.NullBool) *bool {
	if !n.Valid {
		return nil
	}
	v := n.Bool
	return &v
}

// KnownHostKey returns the trusted host key or nil.
func (s *Server) KnownHostKey() *sshx.HostKey {
	if len(s.hostKeyData) == 0 {
		return nil
	}
	return &sshx.HostKey{Type: s.HostKeyType, Fingerprint: s.HostKeyFingerprint, Data: s.hostKeyData}
}

// Get loads a server.
func (st *Store) Get(ctx context.Context, id string) (*Server, error) {
	return scanServer(st.db.QueryRowContext(ctx, `SELECT `+cols+` FROM servers WHERE id = ?`, id))
}

// List returns all servers ordered by name.
func (st *Store) List(ctx context.Context) ([]*Server, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT `+cols+` FROM servers ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Server{}
	for rows.Next() {
		s, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (st *Store) sealOptional(id, field, v string) []byte {
	if v == "" {
		return nil
	}
	return st.box.Seal([]byte(v), secretContext(id, field))
}

// Insert creates a server with encrypted credentials.
func (st *Store) Insert(ctx context.Context, id string, in Input) error {
	now := dbtime.Now()
	pw, key, pass := st.encryptCredentials(id, in)
	_, err := st.db.ExecContext(ctx, `INSERT INTO servers (id, name, description, host, ssh_port, username, auth_type,
		encrypted_password, encrypted_private_key, encrypted_key_passphrase, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, in.Name, in.Description, in.Host, in.SSHPort, in.Username,
		in.AuthType, pw, key, pass, now, now)
	return err
}

func (st *Store) encryptCredentials(id string, in Input) (pw, key, pass []byte) {
	if in.AuthType == AuthPassword {
		return st.sealOptional(id, "password", in.Password), nil, nil
	}
	return nil, st.sealOptional(id, "private_key", in.PrivateKey), st.sealOptional(id, "key_passphrase", in.KeyPassphrase)
}

// UpdateBasics changes name, description, host and port. Changing host or
// port invalidates the trusted host key because it belongs to the endpoint.
func (st *Store) UpdateBasics(ctx context.Context, id string, in Input, endpointChanged bool) error {
	q := `UPDATE servers SET name = ?, description = ?, host = ?, ssh_port = ?, updated_at = ?`
	args := []any{in.Name, in.Description, in.Host, in.SSHPort, dbtime.Now()}
	if endpointChanged {
		q += `, host_key_type = '', host_key_fingerprint = '', host_key_data = NULL, host_key_trusted_at = NULL,
			host_key_trusted_by = '', status = 'unknown', status_code = '', status_message = ''`
	}
	q += ` WHERE id = ?`
	args = append(args, id)
	res, err := st.db.ExecContext(ctx, q, args...)
	return affected(res, err)
}

// ReplaceCredentials stores new credentials atomically.
func (st *Store) ReplaceCredentials(ctx context.Context, id string, in Input) error {
	pw, key, pass := st.encryptCredentials(id, in)
	res, err := st.db.ExecContext(ctx, `UPDATE servers SET username = ?, auth_type = ?, encrypted_password = ?,
		encrypted_private_key = ?, encrypted_key_passphrase = ?, updated_at = ? WHERE id = ?`,
		in.Username, in.AuthType, pw, key, pass, dbtime.Now(), id)
	return affected(res, err)
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Credentials decrypts the persistent SSH credentials. Callers must wipe
// the returned byte slices after use.
func (st *Store) Credentials(ctx context.Context, id string) (sshx.Credentials, error) {
	var user, authType string
	var pw, key, pass []byte
	err := st.db.QueryRowContext(ctx, `SELECT username, auth_type, encrypted_password, encrypted_private_key,
		encrypted_key_passphrase FROM servers WHERE id = ?`, id).Scan(&user, &authType, &pw, &key, &pass)
	if errors.Is(err, sql.ErrNoRows) {
		return sshx.Credentials{}, ErrNotFound
	}
	if err != nil {
		return sshx.Credentials{}, err
	}
	c := sshx.Credentials{Username: user}
	open := func(ct []byte, field string) ([]byte, error) {
		if ct == nil {
			return nil, nil
		}
		return st.box.Open(ct, secretContext(id, field))
	}
	if c.Password, err = open(pw, "password"); err != nil {
		return c, err
	}
	if c.PrivateKey, err = open(key, "private_key"); err != nil {
		return c, err
	}
	if c.Passphrase, err = open(pass, "key_passphrase"); err != nil {
		return c, err
	}
	return c, nil
}

// TrustHostKey stores an administrator confirmed host key.
func (st *Store) TrustHostKey(ctx context.Context, id string, k *sshx.HostKey, by string) error {
	now := dbtime.Now()
	res, err := st.db.ExecContext(ctx, `UPDATE servers SET host_key_type = ?, host_key_fingerprint = ?, host_key_data = ?,
		host_key_trusted_at = ?, host_key_trusted_by = ?, updated_at = ? WHERE id = ?`,
		k.Type, k.Fingerprint, k.Data, now, by, now, id)
	return affected(res, err)
}

// StatusUpdate is the outcome of a connection test or health check.
type StatusUpdate struct {
	Status, Code, Message string
	Reachable             bool
	SetupState            string // optional promotion
}

// SetStatus stores a status and, if reachable, the last seen time.
func (st *Store) SetStatus(ctx context.Context, id string, u StatusUpdate) error {
	now := dbtime.Now()
	q := `UPDATE servers SET status = ?, status_code = ?, status_message = ?, updated_at = ?`
	args := []any{u.Status, u.Code, u.Message, now}
	if u.Reachable {
		q += `, last_seen_at = ?`
		args = append(args, now)
	}
	if u.SetupState != "" {
		// Never downgrade: only promote new -> connected.
		q += `, setup_state = CASE WHEN setup_state = 'new' THEN ? ELSE setup_state END`
		args = append(args, u.SetupState)
	}
	q += ` WHERE id = ?`
	args = append(args, id)
	res, err := st.db.ExecContext(ctx, q, args...)
	return affected(res, err)
}

// Facts are collected by the health probe.
type Facts struct {
	OSName, OSVersion, Arch, Kernel string
	Systemd, Sudo, Docker, Helper   bool
	DockerVersion                   string
	ClockDrift                      int64
}

// SetFacts stores system information.
func (st *Store) SetFacts(ctx context.Context, id string, f Facts) error {
	now := dbtime.Now()
	res, err := st.db.ExecContext(ctx, `UPDATE servers SET os_name = ?, os_version = ?, architecture = ?, kernel = ?,
		systemd_detected = ?, sudo_detected = ?, docker_detected = ?,
		docker_version = CASE WHEN ? = '' THEN docker_version ELSE ? END,
		helper_status = CASE WHEN ? THEN helper_status ELSE 'not_installed' END,
		clock_drift_seconds = ?, last_health_check_at = ?, updated_at = ? WHERE id = ?`,
		f.OSName, f.OSVersion, f.Arch, f.Kernel, f.Systemd, f.Sudo, f.Docker, f.DockerVersion, f.DockerVersion,
		f.Helper, f.ClockDrift, now, now, id)
	return affected(res, err)
}

// SetDockerVersion stores a version detected with elevated rights.
func (st *Store) SetDockerVersion(ctx context.Context, id, version string) error {
	_, err := st.db.ExecContext(ctx, `UPDATE servers SET docker_version = ?, docker_detected = 1 WHERE id = ?`, version, id)
	return err
}

// Delete removes a server.
func (st *Store) Delete(ctx context.Context, id string) error {
	res, err := st.db.ExecContext(ctx, `DELETE FROM servers WHERE id = ?`, id)
	return affected(res, err)
}

// Count returns number of servers per status.
func (st *Store) CountByStatus(ctx context.Context) (map[string]int, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM servers GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, err
		}
		out[s] = n
	}
	return out, rows.Err()
}

// SetHelper stores the helper version and state. setupState is optional.
func (st *Store) SetHelper(ctx context.Context, id, version, status, setupState string) error {
	q := `UPDATE servers SET helper_version = ?, helper_status = ?, updated_at = ?`
	args := []any{version, status, dbtime.Now()}
	if setupState != "" {
		q += `, setup_state = ?`
		args = append(args, setupState)
	}
	q += ` WHERE id = ?`
	res, err := st.db.ExecContext(ctx, q, append(args, id)...)
	return affected(res, err)
}
