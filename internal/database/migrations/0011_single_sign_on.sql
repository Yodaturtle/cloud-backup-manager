-- Single sign-on with OpenID Connect: accounts are linked by issuer and
-- subject (the permanent ID at the identity provider), sessions remember
-- the provider's session ID (back-channel logout) and the encrypted refresh
-- and ID tokens (periodic check, logout at the provider). web_sessions is
-- rebuilt because SQLite cannot change the CHECK constraint of auth_method.

ALTER TABLE users ADD COLUMN oidc_issuer TEXT;
ALTER TABLE users ADD COLUMN oidc_subject TEXT;
CREATE UNIQUE INDEX idx_users_oidc ON users(oidc_issuer, oidc_subject) WHERE oidc_subject IS NOT NULL;

CREATE TABLE web_sessions_new (
    id                TEXT PRIMARY KEY,
    token_hash        BLOB NOT NULL UNIQUE,
    user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token        TEXT NOT NULL,
    auth_method       TEXT NOT NULL CHECK (auth_method IN ('password', 'passkey', 'recovery_code', 'setup', 'oidc')),
    created_at        TEXT NOT NULL,
    last_seen_at      TEXT NOT NULL,
    expires_at        TEXT NOT NULL,
    step_up_at        TEXT,
    source_ip         TEXT NOT NULL DEFAULT '',
    user_agent        TEXT NOT NULL DEFAULT '',
    oidc_sid          TEXT,
    oidc_refresh_enc  TEXT,
    oidc_id_token_enc TEXT,
    oidc_checked_at   TEXT
);
INSERT INTO web_sessions_new (id, token_hash, user_id, csrf_token, auth_method, created_at, last_seen_at, expires_at,
    step_up_at, source_ip, user_agent)
SELECT id, token_hash, user_id, csrf_token, auth_method, created_at, last_seen_at, expires_at, step_up_at, source_ip, user_agent
FROM web_sessions;
DROP TABLE web_sessions;
ALTER TABLE web_sessions_new RENAME TO web_sessions;
CREATE INDEX idx_web_sessions_user ON web_sessions(user_id);
CREATE INDEX idx_web_sessions_oidc_sid ON web_sessions(oidc_sid) WHERE oidc_sid IS NOT NULL;

-- Groups and roles seen in sign-ins: offered in the rule editor when the
-- directory of the identity provider cannot be read.
CREATE TABLE sso_seen (
    kind         TEXT NOT NULL CHECK (kind IN ('group', 'role', 'realm_role')),
    value        TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (kind, value)
);
