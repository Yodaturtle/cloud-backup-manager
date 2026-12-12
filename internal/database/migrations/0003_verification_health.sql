-- Phase 5: verification state of restore points, job health reasons and SLA.

ALTER TABLE backup_jobs ADD COLUMN sla_hours INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_jobs ADD COLUMN health_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE restore_points ADD COLUMN verification_detail TEXT NOT NULL DEFAULT '';

-- Restore points created by 0.3.0 passed the structural check at ingest.
UPDATE restore_points SET verification_status = 'ingest_checked' WHERE verification_status = 'not_verified';
