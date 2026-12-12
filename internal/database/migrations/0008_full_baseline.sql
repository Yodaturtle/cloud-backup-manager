-- New full baseline runs: '' = normal, 'rehash', 'all'.
ALTER TABLE backup_runs ADD COLUMN full_baseline TEXT NOT NULL DEFAULT '';
