-- Phase 4: backup jobs, sources, runs, run events and restore points.

CREATE TABLE backup_jobs (
    id                        TEXT PRIMARY KEY,
    server_id                 TEXT NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    name                      TEXT NOT NULL,
    description               TEXT NOT NULL DEFAULT '',
    enabled                   INTEGER NOT NULL DEFAULT 1,
    remote_plan_hash          TEXT NOT NULL DEFAULT '',
    plan_revision             INTEGER NOT NULL DEFAULT 0,
    remote_state              TEXT NOT NULL DEFAULT 'pending' CHECK (remote_state IN ('pending', 'installed', 'removed')),
    schedule_type             TEXT NOT NULL DEFAULT 'manual' CHECK (schedule_type IN ('manual', 'daily', 'weekly', 'monthly')),
    schedule_data_json        TEXT NOT NULL DEFAULT '{}',
    timezone                  TEXT NOT NULL DEFAULT 'UTC',
    retention_restore_points  INTEGER NOT NULL DEFAULT 3 CHECK (retention_restore_points >= 1),
    hashing_mode              TEXT NOT NULL DEFAULT 'balanced' CHECK (hashing_mode IN ('balanced', 'strict')),
    compression_mode          TEXT NOT NULL DEFAULT 'balanced' CHECK (compression_mode IN ('fast', 'balanced', 'maximum')),
    bandwidth_limit_bps       INTEGER NOT NULL DEFAULT 0 CHECK (bandwidth_limit_bps >= 0),
    next_run_at               TEXT,
    health                    TEXT NOT NULL DEFAULT 'unknown' CHECK (health IN ('unknown', 'healthy', 'warning', 'error')),
    created_at                TEXT NOT NULL,
    updated_at                TEXT NOT NULL
);
CREATE INDEX idx_backup_jobs_server ON backup_jobs(server_id);

CREATE TABLE job_sources (
    id                  TEXT PRIMARY KEY,
    job_id              TEXT NOT NULL REFERENCES backup_jobs(id) ON DELETE CASCADE,
    source_type         TEXT NOT NULL CHECK (source_type IN ('filesystem')),
    source_config_json  TEXT NOT NULL,
    sort_order          INTEGER NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);
CREATE INDEX idx_job_sources_job ON job_sources(job_id, sort_order);

CREATE TABLE backup_runs (
    id                  TEXT PRIMARY KEY,
    job_id              TEXT NOT NULL REFERENCES backup_jobs(id) ON DELETE CASCADE,
    trigger             TEXT NOT NULL CHECK (trigger IN ('manual', 'scheduled', 'retry')),
    requested_by        TEXT NOT NULL DEFAULT '',
    started_at          TEXT,
    finished_at         TEXT,
    status              TEXT NOT NULL,
    current_phase       TEXT NOT NULL,
    transfer_type       TEXT NOT NULL DEFAULT '',
    logical_bytes       INTEGER NOT NULL DEFAULT 0,
    changed_bytes       INTEGER NOT NULL DEFAULT 0,
    transferred_bytes   INTEGER NOT NULL DEFAULT 0,
    file_count          INTEGER NOT NULL DEFAULT 0,
    changed_file_count  INTEGER NOT NULL DEFAULT 0,
    deleted_file_count  INTEGER NOT NULL DEFAULT 0,
    new_objects         INTEGER NOT NULL DEFAULT 0,
    new_object_bytes    INTEGER NOT NULL DEFAULT 0,
    remote_run_id       TEXT NOT NULL DEFAULT '',
    restore_point_id    TEXT,
    attempt             INTEGER NOT NULL DEFAULT 1,
    error_code          TEXT NOT NULL DEFAULT '',
    message             TEXT NOT NULL DEFAULT '',
    note                TEXT NOT NULL DEFAULT '',
    pin_result          INTEGER NOT NULL DEFAULT 0,
    not_before          TEXT,
    stats_json          TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);
CREATE INDEX idx_backup_runs_job ON backup_runs(job_id, created_at DESC);
CREATE INDEX idx_backup_runs_status ON backup_runs(status);

CREATE TABLE run_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT NOT NULL REFERENCES backup_runs(id) ON DELETE CASCADE,
    created_at  TEXT NOT NULL,
    level       TEXT NOT NULL CHECK (level IN ('info', 'warning', 'error')),
    phase       TEXT NOT NULL,
    code        TEXT NOT NULL DEFAULT '',
    params_json TEXT NOT NULL DEFAULT '{}',
    message     TEXT NOT NULL
);
CREATE INDEX idx_run_events_run ON run_events(run_id, id);

CREATE TABLE restore_points (
    id                   TEXT PRIMARY KEY,
    job_id               TEXT NOT NULL REFERENCES backup_jobs(id) ON DELETE CASCADE,
    run_id               TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    status               TEXT NOT NULL CHECK (status IN ('available', 'deleted', 'corrupt')),
    transfer_type        TEXT NOT NULL,
    logical_bytes        INTEGER NOT NULL,
    physical_new_bytes   INTEGER NOT NULL,
    file_count           INTEGER NOT NULL,
    manifest_path        TEXT NOT NULL,
    verified_at          TEXT,
    verification_status  TEXT NOT NULL DEFAULT 'not_verified',
    pinned               INTEGER NOT NULL DEFAULT 0,
    note                 TEXT NOT NULL DEFAULT '',
    created_at_db        TEXT NOT NULL,
    deleted_at           TEXT
);
CREATE INDEX idx_restore_points_job ON restore_points(job_id, created_at DESC);
