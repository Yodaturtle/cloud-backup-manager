-- Identity binding: accounts are linked by (provider, subject) in their own
-- table, so further providers need no data migration. Users get an e-mail
-- address (linking at the first sign-in) and the emergency administrator
-- flag (local sign-in only, never linked).

CREATE TABLE identity_links (
    provider_id   TEXT NOT NULL,
    subject       TEXT NOT NULL,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (provider_id, subject)
);
CREATE UNIQUE INDEX idx_identity_links_user ON identity_links(user_id, provider_id);

INSERT INTO identity_links (provider_id, subject, user_id, created_at)
    SELECT 'default', oidc_subject, id, created_at FROM users WHERE oidc_subject IS NOT NULL;
UPDATE users SET oidc_issuer = NULL, oidc_subject = NULL WHERE oidc_subject IS NOT NULL;

ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN emergency INTEGER NOT NULL DEFAULT 0;

UPDATE users SET emergency = 1 WHERE id = (
    SELECT u.id FROM users u WHERE u.role = 'administrator' AND u.enabled = 1
      AND NOT EXISTS (SELECT 1 FROM identity_links l WHERE l.user_id = u.id)
    ORDER BY u.created_at LIMIT 1);
