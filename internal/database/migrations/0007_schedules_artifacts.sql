-- cbm:foreign-keys-off
-- Towards 1.0: custom (cron) schedules, generated artifacts and runner
-- priority. backup_jobs is rebuilt because SQLite cannot change the CHECK
-- constraint of schedule_type.

CREATE TABLE backup_jobs_new (
    id                        TEXT PRIMARY KEY,
    server_id                 TEXT NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    name                      TEXT NOT NULL,
    description               TEXT NOT NULL DEFAULT '',
    enabled                   INTEGER NOT NULL DEFAULT 1,
    remote_plan_hash          TEXT NOT NULL DEFAULT '',
    plan_revision             INTEGER NOT NULL DEFAULT 0,
    remote_state              TEXT NOT NULL DEFAULT 'pending' CHECK (remote_state IN ('pending', 'installed', 'removed')),
    schedule_type             TEXT NOT NULL DEFAULT 'manual' CHECK (schedule_type IN ('manual', 'daily', 'weekly', 'monthly', 'custom')),
    schedule_data_json        TEXT NOT NULL DEFAULT '{}',
    timezone                  TEXT NOT NULL DEFAULT 'UTC',
    retention_restore_points  INTEGER NOT NULL DEFAULT 3 CHECK (retention_restore_points >= 1),
    hashing_mode              TEXT NOT NULL DEFAULT 'balanced' CHECK (hashing_mode IN ('balanced', 'strict')),
    compression_mode          TEXT NOT NULL DEFAULT 'balanced' CHECK (compression_mode IN ('fast', 'balanced', 'maximum')),
    bandwidth_limit_bps       INTEGER NOT NULL DEFAULT 0 CHECK (bandwidth_limit_bps >= 0),
    next_run_at               TEXT,
    health                    TEXT NOT NULL DEFAULT 'unknown' CHECK (health IN ('unknown', 'healthy', 'warning', 'error')),
    created_at                TEXT NOT NULL,
    updated_at                TEXT NOT NULL,
    sla_hours                 INTEGER NOT NULL DEFAULT 0,
    health_reason             TEXT NOT NULL DEFAULT '',
    consistency_json          TEXT NOT NULL DEFAULT '{"mode":"live"}',
    last_test_restore_at      TEXT,
    artifacts_json            TEXT NOT NULL DEFAULT '[]',
    resource_priority         TEXT NOT NULL DEFAULT 'normal' CHECK (resource_priority IN ('normal', 'low'))
);

INSERT INTO backup_jobs_new (id, server_id, name, description, enabled, remote_plan_hash, plan_revision, remote_state, schedule_type,
    schedule_data_json, timezone, retention_restore_points, hashing_mode, compression_mode, bandwidth_limit_bps, next_run_at, health,
    created_at, updated_at, sla_hours, health_reason, consistency_json, last_test_restore_at)
SELECT id, server_id, name, description, enabled, remote_plan_hash, plan_revision, remote_state, schedule_type,
    schedule_data_json, timezone, retention_restore_points, hashing_mode, compression_mode, bandwidth_limit_bps, next_run_at, health,
    created_at, updated_at, sla_hours, health_reason, consistency_json, last_test_restore_at
FROM backup_jobs;

DROP TABLE backup_jobs;
ALTER TABLE backup_jobs_new RENAME TO backup_jobs;
CREATE INDEX idx_backup_jobs_server ON backup_jobs(server_id);
