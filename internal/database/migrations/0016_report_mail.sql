-- Time of the last summary report mail.
CREATE TABLE report_mail_state (
    kind    TEXT PRIMARY KEY,
    last_at TEXT NOT NULL
);
