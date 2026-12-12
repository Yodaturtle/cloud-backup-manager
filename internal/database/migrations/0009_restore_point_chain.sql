-- Restore point chain view (UI revision 0.12.0): the physically stored size
-- of a restore point is the on-disk size of the objects it references that
-- its predecessor in the chain does not reference, plus its own manifest.
-- chain_prev_id records the predecessor the value was computed against, so
-- the value is recomputed when retention or a deletion changes the chain
-- (the new oldest point then becomes the full backup with its full size).
ALTER TABLE restore_points ADD COLUMN stored_bytes INTEGER;
ALTER TABLE restore_points ADD COLUMN chain_prev_id TEXT;
ALTER TABLE restore_points ADD COLUMN stored_measured_at TEXT;
