-- Central mail module: log of every message (without content) and a
-- persistent queue that holds the encrypted message until it is delivered.
CREATE TABLE mail_log (
    id            TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('message', 'test', 'check')),
    trigger       TEXT NOT NULL DEFAULT '',
    username      TEXT NOT NULL DEFAULT '',
    from_address  TEXT NOT NULL DEFAULT '',
    from_name     TEXT NOT NULL DEFAULT '',
    to_json       TEXT NOT NULL DEFAULT '[]',
    cc_json       TEXT NOT NULL DEFAULT '[]',
    bcc_json      TEXT NOT NULL DEFAULT '[]',
    reply_to      TEXT NOT NULL DEFAULT '',
    subject       TEXT NOT NULL DEFAULT '',
    message_id    TEXT NOT NULL DEFAULT '',
    transport     TEXT NOT NULL DEFAULT '',
    mode          TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL CHECK (status IN ('sent', 'simulated', 'not_sent', 'queued', 'failed')),
    attempts      INTEGER NOT NULL DEFAULT 0,
    response      TEXT NOT NULL DEFAULT '',
    attachments_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_mail_log_created ON mail_log(created_at);

CREATE TABLE mail_queue (
    log_id          TEXT PRIMARY KEY REFERENCES mail_log(id) ON DELETE CASCADE,
    payload_enc     BLOB NOT NULL,
    next_attempt_at TEXT NOT NULL
);
CREATE INDEX idx_mail_queue_due ON mail_queue(next_attempt_at);
