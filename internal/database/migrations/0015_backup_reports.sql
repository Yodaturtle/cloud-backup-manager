-- Backup reports: a snapshot of every finished run (summary, sources,
-- timeline). Reports have their own retention and stay when the run, the
-- restore point or the job is gone.
CREATE TABLE backup_reports (
    id                 TEXT PRIMARY KEY,
    run_id             TEXT NOT NULL UNIQUE,
    job_id             TEXT NOT NULL,
    job_name           TEXT NOT NULL,
    server_id          TEXT NOT NULL,
    server_name        TEXT NOT NULL,
    status             TEXT NOT NULL,
    trigger            TEXT NOT NULL,
    requested_by       TEXT NOT NULL DEFAULT '',
    started_at         TEXT,
    finished_at        TEXT NOT NULL,
    duration_seconds   REAL NOT NULL DEFAULT 0,
    transfer_type      TEXT NOT NULL DEFAULT '',
    logical_bytes      INTEGER NOT NULL DEFAULT 0,
    transferred_bytes  INTEGER NOT NULL DEFAULT 0,
    new_object_bytes   INTEGER NOT NULL DEFAULT 0,
    file_count         INTEGER NOT NULL DEFAULT 0,
    changed_file_count INTEGER NOT NULL DEFAULT 0,
    warning_count      INTEGER NOT NULL DEFAULT 0,
    error_code         TEXT NOT NULL DEFAULT '',
    message            TEXT NOT NULL DEFAULT '',
    restore_point_id   TEXT NOT NULL DEFAULT '',
    data_json          TEXT NOT NULL DEFAULT '{}',
    created_at         TEXT NOT NULL
);
CREATE INDEX idx_backup_reports_job ON backup_reports(job_id, finished_at DESC);
CREATE INDEX idx_backup_reports_finished ON backup_reports(finished_at DESC);
