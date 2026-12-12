-- Phase 8: notification states and repository keys.

CREATE TABLE notifications (
    id           TEXT PRIMARY KEY,
    event_type   TEXT NOT NULL,
    entity_type  TEXT NOT NULL,
    entity_id    TEXT NOT NULL,
    title        TEXT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('open', 'resolved')),
    opened_at    TEXT NOT NULL,
    last_sent_at TEXT,
    resolved_at  TEXT,
    send_error   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_notifications_open ON notifications(event_type, entity_type, entity_id, state);
CREATE INDEX idx_notifications_opened ON notifications(opened_at DESC);

-- One data encryption key per job, wrapped with the application master
-- key. No foreign key: repository data (and therefore its key) may outlive
-- the job record when "keep data" is chosen on deletion.
CREATE TABLE job_keys (
    job_id      TEXT PRIMARY KEY,
    wrapped_key TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
