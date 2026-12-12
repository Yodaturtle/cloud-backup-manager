-- Accounts of the identity provider that were deleted there or no longer
-- match a rule: since when and why (deleted, no_mapping).
ALTER TABLE users ADD COLUMN orphaned_since TEXT;
ALTER TABLE users ADD COLUMN orphan_reason TEXT NOT NULL DEFAULT '';
