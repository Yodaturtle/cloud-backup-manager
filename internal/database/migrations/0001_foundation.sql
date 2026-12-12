-- Phase 1 + 2: users, authentication, audit, settings, managed servers.
-- All timestamps are UTC text in the fixed-width format of package dbtime.

CREATE TABLE users (
    id                   TEXT PRIMARY KEY,
    username             TEXT NOT NULL COLLATE NOCASE UNIQUE,
    display_name         TEXT NOT NULL,
    password_hash        TEXT NOT NULL,
    role                 TEXT NOT NULL CHECK (role IN ('administrator', 'operator', 'viewer')),
    enabled              INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    theme                TEXT NOT NULL DEFAULT 'dark' CHECK (theme IN ('dark', 'light', 'system')),
    language             TEXT NOT NULL DEFAULT '' CHECK (language IN ('', 'de', 'en')),
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    last_login_at        TEXT
);

CREATE TABLE web_sessions (
    id            TEXT PRIMARY KEY,
    token_hash    BLOB NOT NULL UNIQUE,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token    TEXT NOT NULL,
    auth_method   TEXT NOT NULL CHECK (auth_method IN ('password', 'passkey', 'recovery_code', 'setup')),
    created_at    TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    step_up_at    TEXT,
    source_ip     TEXT NOT NULL DEFAULT '',
    user_agent    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_web_sessions_user ON web_sessions(user_id);

CREATE TABLE passkeys (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   BLOB NOT NULL UNIQUE,
    -- Complete WebAuthn credential record (public key, sign counter, flags,
    -- transports, attestation metadata) as serialized by the library.
    credential_json TEXT NOT NULL,
    sign_count      INTEGER NOT NULL DEFAULT 0,
    name            TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    last_used_at    TEXT
);
CREATE INDEX idx_passkeys_user ON passkeys(user_id);

CREATE TABLE recovery_codes (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  BLOB NOT NULL UNIQUE,
    used_at    TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_recovery_codes_user ON recovery_codes(user_id);

-- Persisted so that restarting the process does not reset brute-force counters.
CREATE TABLE login_throttle (
    throttle_key  TEXT PRIMARY KEY,
    failures      INTEGER NOT NULL,
    window_start  TEXT NOT NULL,
    locked_until  TEXT
);

CREATE TABLE audit_events (
    id            TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    user_id       TEXT,
    username      TEXT NOT NULL DEFAULT '',
    source_ip     TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL,
    category      TEXT NOT NULL CHECK (category IN ('security', 'configuration', 'backup', 'restore', 'system')),
    entity_type   TEXT NOT NULL DEFAULT '',
    entity_id     TEXT NOT NULL DEFAULT '',
    result        TEXT NOT NULL CHECK (result IN ('success', 'failure')),
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_audit_created ON audit_events(created_at);
CREATE INDEX idx_audit_entity ON audit_events(entity_type, entity_id);

-- Non-sensitive settings as JSON values. Secrets are never stored here.
CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE servers (
    id                        TEXT PRIMARY KEY,
    name                      TEXT NOT NULL,
    description               TEXT NOT NULL DEFAULT '',
    host                      TEXT NOT NULL,
    ssh_port                  INTEGER NOT NULL CHECK (ssh_port BETWEEN 1 AND 65535),
    username                  TEXT NOT NULL,
    auth_type                 TEXT NOT NULL CHECK (auth_type IN ('password', 'ssh_key')),
    encrypted_password        BLOB,
    encrypted_private_key     BLOB,
    encrypted_key_passphrase  BLOB,
    host_key_type             TEXT NOT NULL DEFAULT '',
    host_key_fingerprint      TEXT NOT NULL DEFAULT '',
    host_key_data             BLOB,
    host_key_trusted_at       TEXT,
    host_key_trusted_by       TEXT NOT NULL DEFAULT '',
    setup_state               TEXT NOT NULL DEFAULT 'new'
                              CHECK (setup_state IN ('new', 'connected', 'ready')),
    status                    TEXT NOT NULL DEFAULT 'unknown'
                              CHECK (status IN ('unknown', 'healthy', 'warning', 'error')),
    status_code               TEXT NOT NULL DEFAULT '',
    status_message            TEXT NOT NULL DEFAULT '',
    helper_version            TEXT NOT NULL DEFAULT '',
    helper_status             TEXT NOT NULL DEFAULT 'not_installed',
    docker_detected           INTEGER,
    docker_version            TEXT NOT NULL DEFAULT '',
    os_name                   TEXT NOT NULL DEFAULT '',
    os_version                TEXT NOT NULL DEFAULT '',
    architecture              TEXT NOT NULL DEFAULT '',
    kernel                    TEXT NOT NULL DEFAULT '',
    systemd_detected          INTEGER,
    sudo_detected             INTEGER,
    clock_drift_seconds       INTEGER,
    created_at                TEXT NOT NULL,
    updated_at                TEXT NOT NULL,
    last_seen_at              TEXT,
    last_health_check_at      TEXT
);
CREATE INDEX idx_servers_name ON servers(name);
