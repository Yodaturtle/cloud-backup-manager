-- Phase 7: restores and exports.

CREATE TABLE restores (
    id                TEXT PRIMARY KEY,
    kind              TEXT NOT NULL CHECK (kind IN ('restore', 'test')),
    restore_point_id  TEXT NOT NULL,
    job_id            TEXT NOT NULL REFERENCES backup_jobs(id) ON DELETE CASCADE,
    target_server_id  TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    status            TEXT NOT NULL,
    phase             TEXT NOT NULL DEFAULT '',
    options_json      TEXT NOT NULL,
    preview_json      TEXT NOT NULL DEFAULT '{}',
    result_json       TEXT NOT NULL DEFAULT '{}',
    error_code        TEXT NOT NULL DEFAULT '',
    message           TEXT NOT NULL DEFAULT '',
    safety_run_id     TEXT NOT NULL DEFAULT '',
    created_by        TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    started_at        TEXT,
    finished_at       TEXT
);
CREATE INDEX idx_restores_created ON restores(created_at DESC);

CREATE TABLE restore_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    restore_id  TEXT NOT NULL REFERENCES restores(id) ON DELETE CASCADE,
    created_at  TEXT NOT NULL,
    level       TEXT NOT NULL,
    code        TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    message     TEXT NOT NULL
);
CREATE INDEX idx_restore_events ON restore_events(restore_id, id);

CREATE TABLE exports (
    id                TEXT PRIMARY KEY,
    restore_point_id  TEXT NOT NULL,
    job_id            TEXT NOT NULL REFERENCES backup_jobs(id) ON DELETE CASCADE,
    format            TEXT NOT NULL CHECK (format IN ('tar.zst', 'tar.gz', 'zip')),
    paths_json        TEXT NOT NULL DEFAULT '[]',
    status            TEXT NOT NULL CHECK (status IN ('running', 'ready', 'failed', 'expired')),
    size_bytes        INTEGER NOT NULL DEFAULT 0,
    sha256            TEXT NOT NULL DEFAULT '',
    files             INTEGER NOT NULL DEFAULT 0,
    message           TEXT NOT NULL DEFAULT '',
    created_by        TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    expires_at        TEXT NOT NULL
);

ALTER TABLE backup_jobs ADD COLUMN last_test_restore_at TEXT;
