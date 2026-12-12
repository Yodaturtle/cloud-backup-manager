-- Last complete verification per job. Before, it was derived from the
-- restore points still present; retention removed that information again,
-- and the periodic verification never started for jobs with frequent
-- backups (the newest point was always younger than the interval).
ALTER TABLE backup_jobs ADD COLUMN last_full_verify_at TEXT;
UPDATE backup_jobs SET last_full_verify_at = (
    SELECT MAX(rp.verified_at) FROM restore_points rp
    WHERE rp.job_id = backup_jobs.id AND rp.verification_status = 'verified');

-- Compose projects that a job backs up completely and that follow changes
-- (new volumes, bind mounts and files are added automatically).
ALTER TABLE backup_jobs ADD COLUMN follow_stacks_json TEXT NOT NULL DEFAULT '[]';
