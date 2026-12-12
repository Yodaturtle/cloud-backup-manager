package engine

import (
	"context"
	"database/sql"
	"sync"

	"cloudbackupmanager/internal/dbtime"
)

// Backup types of restore points as shown in the UI: the oldest
// point of a job is the full backup the chain starts with; every later
// point stores only what changed against its predecessor. The type is
// derived from the current chain, so after retention removed the old full
// backup the next point is reported as the (synthetic) full backup.
const (
	BackupTypeFull        = "full"
	BackupTypeIncremental = "incremental"
)

type chainPoint struct {
	id       string
	prev     sql.NullString
	measured bool
}

// chainPoints lists the points that hold data (available and corrupt),
// oldest first.
func (st *Store) chainPoints(ctx context.Context, jobID string) ([]chainPoint, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT id, chain_prev_id, stored_bytes IS NOT NULL FROM restore_points
		WHERE job_id = ? AND status IN ('available', 'corrupt') ORDER BY created_at ASC, id ASC`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []chainPoint
	for rows.Next() {
		var p chainPoint
		if err := rows.Scan(&p.id, &p.prev, &p.measured); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (st *Store) setStoredBytes(ctx context.Context, id string, n int64, prev string) error {
	_, err := st.db.ExecContext(ctx, `UPDATE restore_points SET stored_bytes = ?, chain_prev_id = ?, stored_measured_at = ? WHERE id = ?`,
		n, prev, dbtime.Now(), id)
	return err
}

// resetStoredBytes forces a new measurement (object files were rewritten).
func (st *Store) resetStoredBytes(ctx context.Context, jobID string) error {
	_, err := st.db.ExecContext(ctx, `UPDATE restore_points SET stored_bytes = NULL, chain_prev_id = NULL WHERE job_id = ?`, jobID)
	return err
}

// jobsWithUnmeasuredPoints returns jobs that have points without a value.
func (st *Store) jobsWithUnmeasuredPoints(ctx context.Context) ([]string, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT DISTINCT job_id FROM restore_points
		WHERE status IN ('available', 'corrupt') AND stored_bytes IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

var chainMu sync.Mutex

// RefreshChain recomputes the stored size of every restore point whose
// predecessor changed since the last measurement (new point, retention,
// manual deletion) or that was never measured. Unchanged points are
// skipped, so after a normal run only the new point is measured.
func (e *Engine) RefreshChain(ctx context.Context, jobID string) error {
	chainMu.Lock()
	defer chainMu.Unlock()
	pts, err := e.store.chainPoints(ctx, jobID)
	if err != nil {
		return err
	}
	prev := ""
	var firstErr error
	for _, p := range pts {
		if !p.measured || p.prev.String != prev {
			n, err := e.repo.StoredBytes(ctx, jobID, p.id, prev)
			if err == nil {
				err = e.store.setStoredBytes(ctx, p.id, n, prev)
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
		prev = p.id
	}
	return firstErr
}

// refreshUnmeasuredChains measures restore points created before 0.12.0
// (background task at start).
func (e *Engine) refreshUnmeasuredChains(ctx context.Context) {
	ids, err := e.store.jobsWithUnmeasuredPoints(ctx)
	if err != nil {
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if err := e.RefreshChain(ctx, id); err != nil {
			e.log.Warn("restore point sizes could not be measured", "job", id, "error", err)
		}
	}
}

// lastCommittedPointDeleted reports whether the restore point of the job's
// latest successful run was deleted. The server's reference state is based
// on that run, so the next run must transfer all file contents again.
func (st *Store) lastCommittedPointDeleted(ctx context.Context, jobID string) bool {
	var status sql.NullString
	err := st.db.QueryRowContext(ctx, `SELECT rp.status FROM backup_runs r LEFT JOIN restore_points rp ON rp.id = r.restore_point_id
		WHERE r.job_id = ? AND r.status = 'completed' AND r.restore_point_id IS NOT NULL
		ORDER BY r.finished_at DESC LIMIT 1`, jobID).Scan(&status)
	return err == nil && status.Valid && status.String == "deleted"
}

func (st *Store) setFullBaseline(ctx context.Context, runID, mode string) {
	st.db.ExecContext(ctx, `UPDATE backup_runs SET full_baseline = ? WHERE id = ?`, mode, runID)
}

// Predecessor returns the restore point before rp in its job's chain ("" for
// the oldest point, which is the full backup).
func (st *Store) Predecessor(ctx context.Context, rp *RestorePoint) string {
	var id string
	st.db.QueryRowContext(ctx, `SELECT id FROM restore_points WHERE job_id = ? AND status IN ('available', 'corrupt')
		AND (created_at < ? OR (created_at = ? AND id < ?)) ORDER BY created_at DESC, id DESC LIMIT 1`,
		rp.JobID, dbtime.Format(rp.CreatedAt), dbtime.Format(rp.CreatedAt), rp.ID).Scan(&id)
	return id
}
