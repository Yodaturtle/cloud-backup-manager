-- Phase 6: Docker discovery cache and job consistency settings.

CREATE TABLE docker_scans (
    server_id   TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    scanned_at  TEXT NOT NULL,
    scan_json   TEXT NOT NULL
);

ALTER TABLE backup_jobs ADD COLUMN consistency_json TEXT NOT NULL DEFAULT '{"mode":"live"}';
