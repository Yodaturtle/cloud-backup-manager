// Package engine runs backups: queue, worker pool, executor with the
// two-phase commit, retention, scheduler and job management.
package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"cloudbackupmanager/internal/dbtime"
)

// Run statuses. Phases use the same names.
const (
	StatusQueued      = "queued"
	StatusConnecting  = "connecting"
	StatusStarting    = "starting_remote_job"
	StatusScanning    = "scanning"
	StatusReady       = "ready_for_download"
	StatusDownloading = "downloading"
	StatusVerifying   = "verifying"
	StatusIngesting   = "ingesting"
	StatusCommitting  = "committing"
	StatusRetention   = "retention"
	StatusCompleted   = "completed"
	StatusFailed      = "failed"
	StatusCanceled    = "canceled"
	StatusInterrupted = "interrupted"
	StatusWaitRetry   = "waiting_for_retry"
)

// Terminal reports whether a status is final.
func Terminal(s string) bool {
	return s == StatusCompleted || s == StatusFailed || s == StatusCanceled || s == StatusInterrupted
}

// ErrNotFound is returned for unknown runs or restore points.
var ErrNotFound = errors.New("not found")

// Run is the API view of a backup run.
type Run struct {
	ID               string    `json:"id"`
	JobID            string    `json:"job_id"`
	JobName          string    `json:"job_name"`
	ServerID         string    `json:"server_id"`
	ServerName       string    `json:"server_name"`
	Trigger          string    `json:"trigger"`
	RequestedBy      string    `json:"requested_by"`
	Status           string    `json:"status"`
	Phase            string    `json:"phase"`
	TransferType     string    `json:"transfer_type"`
	LogicalBytes     int64     `json:"logical_bytes"`
	ChangedBytes     int64     `json:"changed_bytes"`
	TransferredBytes int64     `json:"transferred_bytes"`
	FileCount        int64     `json:"file_count"`
	ChangedFiles     int64     `json:"changed_file_count"`
	DeletedFiles     int64     `json:"deleted_file_count"`
	NewObjects       int64     `json:"new_objects"`
	NewObjectBytes   int64     `json:"new_object_bytes"`
	RestorePointID   string    `json:"restore_point_id"`
	Attempt          int       `json:"attempt"`
	ErrorCode        string    `json:"error_code"`
	Message          string    `json:"message"`
	Note             string    `json:"note"`
	PinResult        bool      `json:"pin_result"`
	FullBaseline     string    `json:"full_baseline"` // "", rehash, all
	Progress         *Progress `json:"progress,omitempty"`
	// WarningCount is the number of warnings in the timeline; a completed
	// run with warnings is shown as "completed with warnings".
	WarningCount int            `json:"warning_count"`
	Stats        map[string]any `json:"stats"`
	StartedAt    *time.Time     `json:"started_at"`
	FinishedAt   *time.Time     `json:"finished_at"`
	NotBefore    *time.Time     `json:"not_before"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
	Events       []Event        `json:"events,omitempty"`
}

// Event is one timeline entry of a run.
type Event struct {
	At      time.Time      `json:"at"`
	Level   string         `json:"level"`
	Phase   string         `json:"phase"`
	Code    string         `json:"code"`
	Params  map[string]any `json:"params"`
	Message string         `json:"message"`
}

// P is a shorthand for event parameters.
type P = map[string]any

// RestorePoint is the API view of a restore point.
type RestorePoint struct {
	ID               string      `json:"id"`
	JobID            string      `json:"job_id"`
	RunID            string      `json:"run_id"`
	CreatedAt        time.Time   `json:"created_at"`
	Status           string      `json:"status"`
	TransferType     string      `json:"transfer_type"`
	LogicalBytes     int64       `json:"logical_bytes"`
	PhysicalNewBytes int64       `json:"physical_new_bytes"`
	FileCount        int64       `json:"file_count"`
	Verification     string      `json:"verification_status"`
	VerifiedAt       *time.Time  `json:"verified_at"`
	VerifyDetail     *VerifyInfo `json:"verification_detail"`
	Pinned           bool        `json:"pinned"`
	Note             string      `json:"note"`
	JobName          string      `json:"job_name"`
	ServerID         string      `json:"server_id"`
	ServerName       string      `json:"server_name"`
	RunStartedAt     *time.Time  `json:"run_started_at"`
	RunFinishedAt    *time.Time  `json:"run_finished_at"`
	TransferredBytes int64       `json:"transferred_bytes"`
	// BackupType is the point's current role in the chain (full for the
	// oldest point, incremental otherwise); it changes when retention
	// removes the predecessor.
	BackupType string `json:"backup_type"`
	// StoredBytes is the size the point physically occupies in the
	// repository (nil while it is being measured).
	StoredBytes *int64 `json:"stored_bytes"`
	// CompletedAt is when the point was finished and committed to the
	// repository (after transfer, checks and ingest).
	CompletedAt time.Time `json:"completed_at"`
}

// VerifyInfo is stored as verification_detail.
type VerifyInfo struct {
	Full     bool     `json:"full"`
	Objects  int64    `json:"objects"`
	Bytes    int64    `json:"bytes"`
	Problems []string `json:"problems"`
	Seconds  float64  `json:"seconds"`
}

// Store persists runs, events and restore points.
type Store struct{ db *sql.DB }

// NewStore creates a store.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

const runColumns = `r.id, r.job_id, j.name, j.server_id, s.name, r.trigger, r.requested_by, r.status, r.current_phase, r.transfer_type,
	r.logical_bytes, r.changed_bytes, r.transferred_bytes, r.file_count, r.changed_file_count, r.deleted_file_count, r.new_objects,
	r.new_object_bytes, COALESCE(r.restore_point_id, ''), r.attempt, r.error_code, r.message, r.note, r.pin_result, r.stats_json,
	r.started_at, r.finished_at, r.not_before, r.created_at, r.updated_at, r.full_baseline,
	(SELECT COUNT(*) FROM run_events e WHERE e.run_id = r.id AND e.level = 'warning')`

const runFrom = ` FROM backup_runs r JOIN backup_jobs j ON j.id = r.job_id JOIN servers s ON s.id = j.server_id`

func scanRun(row interface{ Scan(...any) error }) (*Run, error) {
	var r Run
	var stats, created, updated string
	var started, finished, notBefore sql.NullString
	if err := row.Scan(&r.ID, &r.JobID, &r.JobName, &r.ServerID, &r.ServerName, &r.Trigger, &r.RequestedBy, &r.Status, &r.Phase,
		&r.TransferType, &r.LogicalBytes, &r.ChangedBytes, &r.TransferredBytes, &r.FileCount, &r.ChangedFiles, &r.DeletedFiles,
		&r.NewObjects, &r.NewObjectBytes, &r.RestorePointID, &r.Attempt, &r.ErrorCode, &r.Message, &r.Note, &r.PinResult, &stats,
		&started, &finished, &notBefore, &created, &updated, &r.FullBaseline, &r.WarningCount); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	json.Unmarshal([]byte(stats), &r.Stats)
	r.StartedAt, r.FinishedAt, r.NotBefore = dbtime.ParseNull(started), dbtime.ParseNull(finished), dbtime.ParseNull(notBefore)
	r.CreatedAt, r.UpdatedAt = dbtime.Parse(created), dbtime.Parse(updated)
	return &r, nil
}

// Create inserts a queued run.
func (st *Store) Create(ctx context.Context, r *Run) error {
	now := dbtime.Now()
	var nb any
	if r.NotBefore != nil {
		nb = dbtime.Format(*r.NotBefore)
	}
	_, err := st.db.ExecContext(ctx, `INSERT INTO backup_runs (id, job_id, trigger, requested_by, status, current_phase, remote_run_id,
		attempt, note, pin_result, not_before, created_at, updated_at, full_baseline) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.JobID, r.Trigger, r.RequestedBy, StatusQueued, StatusQueued, r.ID, r.Attempt, r.Note, r.PinResult, nb, now, now, r.FullBaseline)
	return err
}

// Get returns a run with its events.
func (st *Store) Get(ctx context.Context, id string) (*Run, error) {
	r, err := scanRun(st.db.QueryRowContext(ctx, `SELECT `+runColumns+runFrom+` WHERE r.id = ?`, id))
	if err != nil {
		return nil, err
	}
	rows, err := st.db.QueryContext(ctx, `SELECT created_at, level, phase, code, params_json, message FROM run_events WHERE run_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	r.Events = []Event{}
	for rows.Next() {
		var e Event
		var at, params string
		rows.Scan(&at, &e.Level, &e.Phase, &e.Code, &params, &e.Message)
		json.Unmarshal([]byte(params), &e.Params)
		e.At = dbtime.Parse(at)
		r.Events = append(r.Events, e)
	}
	return r, rows.Err()
}

// List returns runs, newest first. jobID may be empty.
func (st *Store) List(ctx context.Context, jobID string, limit int) ([]*Run, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + runColumns + runFrom
	var args []any
	if jobID != "" {
		q += ` WHERE r.job_id = ?`
		args = append(args, jobID)
	}
	rows, err := st.db.QueryContext(ctx, q+` ORDER BY r.created_at DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Queued returns runs waiting for execution in priority order:
// manual before scheduled, then oldest first.
// Claim moves a queued run to "connecting" if it is still queued. A run
// canceled after the queue was read is not claimed (and not executed).
func (st *Store) Claim(ctx context.Context, id string) bool {
	res, err := st.db.ExecContext(ctx, `UPDATE backup_runs SET status = ?, current_phase = ?, updated_at = ? WHERE id = ? AND status = ?`,
		StatusConnecting, StatusConnecting, dbtime.Now(), id, StatusQueued)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// CancelQueued cancels a run that has not been started; false if it was
// claimed by the dispatcher meanwhile.
func (st *Store) CancelQueued(ctx context.Context, id, msg string) bool {
	now := dbtime.Now()
	res, err := st.db.ExecContext(ctx, `UPDATE backup_runs SET status = ?, error_code = ?, message = ?, finished_at = ?, updated_at = ?
		WHERE id = ? AND status = ?`, StatusCanceled, CodeCanceled, msg, now, now, id, StatusQueued)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

func (st *Store) Queued(ctx context.Context, now time.Time) ([]*Run, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT `+runColumns+runFrom+` WHERE r.status = ? AND (r.not_before IS NULL OR r.not_before <= ?)
		ORDER BY CASE r.trigger WHEN 'manual' THEN 0 WHEN 'retry' THEN 1 ELSE 2 END, r.created_at`, StatusQueued, dbtime.Format(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Active reports whether the job has a non-terminal run.
func (st *Store) Active(ctx context.Context, jobID string) (bool, error) {
	var n int
	err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_runs WHERE job_id = ? AND status NOT IN (?, ?, ?, ?)`,
		jobID, StatusCompleted, StatusFailed, StatusCanceled, StatusInterrupted).Scan(&n)
	return n > 0, err
}

// SetPhase updates status and phase.
func (st *Store) SetPhase(ctx context.Context, id, status string) error {
	now := dbtime.Now()
	_, err := st.db.ExecContext(ctx, `UPDATE backup_runs SET status = ?, current_phase = ?, updated_at = ?,
		started_at = COALESCE(started_at, CASE WHEN ? <> 'queued' THEN ? END) WHERE id = ?`, status, status, now, status, now, id)
	return err
}

// Progress stores counters reported by the runner.
func (st *Store) Progress(ctx context.Context, r *Run) error {
	stats, _ := json.Marshal(r.Stats)
	_, err := st.db.ExecContext(ctx, `UPDATE backup_runs SET transfer_type = ?, logical_bytes = ?, changed_bytes = ?, transferred_bytes = ?,
		file_count = ?, changed_file_count = ?, deleted_file_count = ?, new_objects = ?, new_object_bytes = ?, restore_point_id = NULLIF(?, ''),
		stats_json = ?, updated_at = ? WHERE id = ?`, r.TransferType, r.LogicalBytes, r.ChangedBytes, r.TransferredBytes, r.FileCount,
		r.ChangedFiles, r.DeletedFiles, r.NewObjects, r.NewObjectBytes, r.RestorePointID, string(stats), dbtime.Now(), r.ID)
	return err
}

// Finish marks a run as terminal.
func (st *Store) Finish(ctx context.Context, id, status, code, msg string) error {
	now := dbtime.Now()
	_, err := st.db.ExecContext(ctx, `UPDATE backup_runs SET status = ?, current_phase = CASE WHEN ? = 'completed' THEN 'completed' ELSE current_phase END,
		error_code = ?, message = ?, finished_at = ?, updated_at = ? WHERE id = ?`, status, status, code, truncate(msg, 1000), now, now, id)
	return err
}

// Event appends a timeline entry. The UI translates code with params;
// msg is the English fallback (also used in logs).
func (st *Store) Event(ctx context.Context, run, level, phase, code string, params P, msg string) {
	if params == nil {
		params = P{}
	}
	raw, _ := json.Marshal(params)
	st.db.ExecContext(context.WithoutCancel(ctx), `INSERT INTO run_events (run_id, created_at, level, phase, code, params_json, message)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, run, dbtime.Now(), level, phase, code, string(raw), truncate(msg, 2000))
}

// InterruptOpen marks all non-terminal runs as interrupted (after a
// restart) and returns their IDs.
func (st *Store) InterruptOpen(ctx context.Context) ([]string, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT id FROM backup_runs WHERE status NOT IN (?, ?, ?, ?, ?)`,
		StatusCompleted, StatusFailed, StatusCanceled, StatusInterrupted, StatusQueued)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		st.Finish(ctx, id, StatusInterrupted, "INTERRUPTED", "the application was restarted during the run")
		st.Event(ctx, id, "error", StatusInterrupted, "interrupted", nil, "Run interrupted by an application restart")
	}
	return ids, nil
}

// LastStarted returns the creation time of the latest scheduled or manual
// run of a job.
func (st *Store) LastStarted(ctx context.Context, jobID string) (*time.Time, error) {
	var v sql.NullString
	err := st.db.QueryRowContext(ctx, `SELECT MAX(created_at) FROM backup_runs WHERE job_id = ?`, jobID).Scan(&v)
	return dbtime.ParseNull(v), err
}

// InsertRestorePoint stores a committed restore point.
func (st *Store) InsertRestorePoint(ctx context.Context, rp *RestorePoint, manifest string) error {
	_, err := st.db.ExecContext(ctx, `INSERT INTO restore_points (id, job_id, run_id, created_at, status, transfer_type, logical_bytes,
		physical_new_bytes, file_count, manifest_path, pinned, note, created_at_db, verification_status)
		VALUES (?, ?, ?, ?, 'available', ?, ?, ?, ?, ?, ?, ?, ?, 'ingest_checked')`,
		rp.ID, rp.JobID, rp.RunID, dbtime.Format(rp.CreatedAt), rp.TransferType, rp.LogicalBytes, rp.PhysicalNewBytes, rp.FileCount,
		manifest, rp.Pinned, rp.Note, dbtime.Now())
	return err
}

const rpColumns = `rp.id, rp.job_id, rp.run_id, rp.created_at, rp.status, rp.transfer_type, rp.logical_bytes, rp.physical_new_bytes,
	rp.file_count, rp.verification_status, rp.verified_at, rp.verification_detail, rp.pinned, rp.note, j.name, j.server_id, s.name,
	COALESCE(r.started_at, ''), COALESCE(r.finished_at, ''), COALESCE(r.transferred_bytes, 0),
	CASE WHEN EXISTS (SELECT 1 FROM restore_points o WHERE o.job_id = rp.job_id AND o.status IN ('available', 'corrupt')
		AND (o.created_at < rp.created_at OR (o.created_at = rp.created_at AND o.id < rp.id))) THEN 'incremental' ELSE 'full' END,
	rp.stored_bytes, rp.created_at_db`

const rpFrom = ` FROM restore_points rp JOIN backup_jobs j ON j.id = rp.job_id JOIN servers s ON s.id = j.server_id
	LEFT JOIN backup_runs r ON r.id = rp.run_id`

func scanRP(row interface{ Scan(...any) error }) (*RestorePoint, error) {
	var rp RestorePoint
	var created, detail, runStart, runEnd, completed string
	var verified sql.NullString
	var stored sql.NullInt64
	if err := row.Scan(&rp.ID, &rp.JobID, &rp.RunID, &created, &rp.Status, &rp.TransferType, &rp.LogicalBytes, &rp.PhysicalNewBytes,
		&rp.FileCount, &rp.Verification, &verified, &detail, &rp.Pinned, &rp.Note, &rp.JobName, &rp.ServerID, &rp.ServerName,
		&runStart, &runEnd, &rp.TransferredBytes, &rp.BackupType, &stored, &completed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	rp.CreatedAt, rp.VerifiedAt, rp.CompletedAt = dbtime.Parse(created), dbtime.ParseNull(verified), dbtime.Parse(completed)
	if stored.Valid {
		n := stored.Int64
		rp.StoredBytes = &n
	}
	if detail != "" {
		rp.VerifyDetail = &VerifyInfo{}
		json.Unmarshal([]byte(detail), rp.VerifyDetail)
	}
	if runStart != "" {
		t := dbtime.Parse(runStart)
		rp.RunStartedAt = &t
	}
	if runEnd != "" {
		t := dbtime.Parse(runEnd)
		rp.RunFinishedAt = &t
	}
	return &rp, nil
}

// RestorePoints lists available restore points of a job, newest first.
func (st *Store) RestorePoints(ctx context.Context, jobID string) ([]*RestorePoint, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT `+rpColumns+rpFrom+` WHERE rp.job_id = ? AND rp.status = 'available'
		ORDER BY rp.created_at DESC`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RestorePoint{}
	for rows.Next() {
		rp, err := scanRP(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rp)
	}
	return out, rows.Err()
}

// GetRestorePoint returns one restore point.
func (st *Store) GetRestorePoint(ctx context.Context, id string) (*RestorePoint, error) {
	return scanRP(st.db.QueryRowContext(ctx, `SELECT `+rpColumns+rpFrom+` WHERE rp.id = ?`, id))
}

// UpdateRestorePoint changes pin and note.
func (st *Store) UpdateRestorePoint(ctx context.Context, id string, pinned bool, note string) error {
	res, err := st.db.ExecContext(ctx, `UPDATE restore_points SET pinned = ?, note = ? WHERE id = ? AND status = 'available'`, pinned, note, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkRestorePointDeleted flags a restore point as removed by retention.
func (st *Store) MarkRestorePointDeleted(ctx context.Context, id string) error {
	_, err := st.db.ExecContext(ctx, `UPDATE restore_points SET status = 'deleted', deleted_at = ? WHERE id = ?`, dbtime.Now(), id)
	return err
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// RPFilter selects restore points for the global overview.
type RPFilter struct {
	ServerID, JobID, Status, Verification string
	Pinned                                *bool
	From, To                              *time.Time
	Limit                                 int
}

// ListRestorePoints lists restore points across jobs, newest first.
// Deleted restore points are only returned when requested explicitly.
func (st *Store) ListRestorePoints(ctx context.Context, f RPFilter) ([]*RestorePoint, error) {
	q := `SELECT ` + rpColumns + rpFrom + ` WHERE 1 = 1`
	var args []any
	if f.ServerID != "" {
		q += ` AND j.server_id = ?`
		args = append(args, f.ServerID)
	}
	if f.JobID != "" {
		q += ` AND rp.job_id = ?`
		args = append(args, f.JobID)
	}
	if f.Status != "" {
		q += ` AND rp.status = ?`
		args = append(args, f.Status)
	} else {
		q += ` AND rp.status <> 'deleted'`
	}
	if f.Verification != "" {
		q += ` AND rp.verification_status = ?`
		args = append(args, f.Verification)
	}
	if f.Pinned != nil {
		q += ` AND rp.pinned = ?`
		args = append(args, *f.Pinned)
	}
	if f.From != nil {
		q += ` AND rp.created_at >= ?`
		args = append(args, dbtime.Format(*f.From))
	}
	if f.To != nil {
		q += ` AND rp.created_at < ?`
		args = append(args, dbtime.Format(*f.To))
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 500
	}
	rows, err := st.db.QueryContext(ctx, q+` ORDER BY rp.created_at DESC LIMIT ?`, append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RestorePoint{}
	for rows.Next() {
		rp, err := scanRP(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rp)
	}
	return out, rows.Err()
}

// RestorePointIDs returns the IDs of a job's restore points with a status.
func (st *Store) RestorePointIDs(ctx context.Context, jobID, status string) ([]string, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT id FROM restore_points WHERE job_id = ? AND status = ?`, jobID, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetVerification stores a verification state (queued, running, verified,
// failed) and, for final states, the time and details.
func (st *Store) SetVerification(ctx context.Context, id, state string, detail *VerifyInfo, corrupt bool) error {
	if detail == nil {
		_, err := st.db.ExecContext(ctx, `UPDATE restore_points SET verification_status = ? WHERE id = ? AND status <> 'deleted'`, state, id)
		return err
	}
	raw, _ := json.Marshal(detail)
	q := `UPDATE restore_points SET verification_status = ?, verified_at = ?, verification_detail = ?`
	if corrupt {
		q += `, status = 'corrupt'`
	}
	_, err := st.db.ExecContext(ctx, q+` WHERE id = ? AND status <> 'deleted'`, state, dbtime.Now(), string(raw), id)
	return err
}

// ResetVerification returns queued or running verifications to their
// previous final state after a restart.
func (st *Store) ResetVerification(ctx context.Context) error {
	_, err := st.db.ExecContext(ctx, `UPDATE restore_points SET verification_status = CASE
		WHEN verification_detail = '' THEN 'ingest_checked'
		WHEN status = 'corrupt' THEN 'failed' ELSE 'verified' END
		WHERE verification_status IN ('queued', 'running')`)
	return err
}

// LastFinishedRun returns the latest run that ended as completed, failed
// or interrupted (canceled runs are ignored for health).
func (st *Store) LastFinishedRun(ctx context.Context, jobID string) (*Run, error) {
	return scanRun(st.db.QueryRowContext(ctx, `SELECT `+runColumns+runFrom+` WHERE r.job_id = ? AND r.status IN (?, ?, ?)
		ORDER BY r.created_at DESC LIMIT 1`, jobID, StatusCompleted, StatusFailed, StatusInterrupted))
}

// LatestVerifiedAt returns the newest full verification of a job.
func (st *Store) LatestVerifiedAt(ctx context.Context, jobID string) *time.Time {
	var v sql.NullString
	st.db.QueryRowContext(ctx, `SELECT last_full_verify_at FROM backup_jobs WHERE id = ?`, jobID).Scan(&v)
	return dbtime.ParseNull(v)
}

// SetJobVerified records a successful complete verification of one of the
// job's restore points.
func (st *Store) SetJobVerified(ctx context.Context, jobID string) error {
	_, err := st.db.ExecContext(ctx, `UPDATE backup_jobs SET last_full_verify_at = ? WHERE id = ?`, dbtime.Now(), jobID)
	return err
}

// legacyMissingSource parses the text notice of older helpers about a
// missing source.
func legacyMissingSource(text string) (string, bool) {
	rest, ok := strings.CutPrefix(text, "source ")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(rest, " is missing and was skipped")
}

// LastMissingSources returns the sources that were missing in the job's
// latest successful run (including the text notices of older helpers).
func (st *Store) LastMissingSources(ctx context.Context, jobID string) map[string]bool {
	out := map[string]bool{}
	rows, err := st.db.QueryContext(ctx, `SELECT e.code, e.params_json FROM run_events e
		WHERE e.code IN ('source_missing', 'source_still_missing', 'remote_warning') AND e.run_id =
		(SELECT id FROM backup_runs WHERE job_id = ? AND status = 'completed' ORDER BY finished_at DESC LIMIT 1)`, jobID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var code, raw string
		var p struct {
			Name string `json:"name"`
			Text string `json:"text"`
		}
		if rows.Scan(&code, &raw) != nil || json.Unmarshal([]byte(raw), &p) != nil {
			continue
		}
		if code == "remote_warning" {
			if path, ok := legacyMissingSource(p.Text); ok {
				out[path] = true
			}
			continue
		}
		if p.Name != "" {
			out[p.Name] = true
		}
	}
	return out
}

// LastStackParts returns the parts of followed stacks ("project: path")
// that the job's latest successful run added and backed up.
func (st *Store) LastStackParts(ctx context.Context, jobID string) map[string]bool {
	out := map[string]bool{}
	rows, err := st.db.QueryContext(ctx, `SELECT e.params_json FROM run_events e WHERE e.code = 'stack_part_added' AND e.run_id =
		(SELECT id FROM backup_runs WHERE job_id = ? AND status = 'completed' ORDER BY finished_at DESC LIMIT 1)`, jobID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var p struct {
			Name string `json:"name"`
		}
		if rows.Scan(&raw) == nil && json.Unmarshal([]byte(raw), &p) == nil && p.Name != "" {
			out[p.Name] = true
		}
	}
	return out
}

// LastCompletedLogicalBytes returns the logical size of the job's latest
// successful run (0 if there is none).
func (st *Store) LastCompletedLogicalBytes(ctx context.Context, jobID string) int64 {
	var n int64
	st.db.QueryRowContext(ctx, `SELECT logical_bytes FROM backup_runs WHERE job_id = ? AND status = 'completed'
		ORDER BY finished_at DESC LIMIT 1`, jobID).Scan(&n)
	return n
}

// Stats summarizes runs and restore points for the dashboard.
type Stats struct {
	RunsFinished     int `json:"runs_finished"`
	RunsCompleted    int `json:"runs_completed"`
	RunsFailed       int `json:"runs_failed"`
	RunsWithWarnings int `json:"runs_with_warnings"`
	RunsActive       int `json:"runs_active"`
	RestorePoints    int `json:"restore_points"`
	Pinned           int `json:"pinned"`
}

// DashboardStats counts runs finished since the given time and all
// available restore points.
func (st *Store) DashboardStats(ctx context.Context, since time.Time) (Stats, error) {
	var s Stats
	err := st.db.QueryRowContext(ctx, `SELECT
		COUNT(*),
		COALESCE(SUM(status = 'completed'), 0),
		COALESCE(SUM(status IN ('failed', 'interrupted')), 0),
		COALESCE(SUM(status = 'completed' AND EXISTS (SELECT 1 FROM run_events e WHERE e.run_id = backup_runs.id AND e.level = 'warning')), 0)
		FROM backup_runs WHERE finished_at IS NOT NULL AND finished_at >= ?`, dbtime.Format(since)).
		Scan(&s.RunsFinished, &s.RunsCompleted, &s.RunsFailed, &s.RunsWithWarnings)
	if err != nil {
		return s, err
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_runs WHERE status NOT IN ('completed', 'failed', 'canceled', 'interrupted')`).Scan(&s.RunsActive); err != nil {
		return s, err
	}
	err = st.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(pinned), 0) FROM restore_points WHERE status = 'available'`).Scan(&s.RestorePoints, &s.Pinned)
	return s, err
}
