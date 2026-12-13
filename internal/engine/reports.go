package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
)

// Report is the snapshot of a finished run. It has its own retention and
// stays when the run, the restore point or the job is gone.
type Report struct {
	ID               string     `json:"id"`
	RunID            string     `json:"run_id"`
	JobID            string     `json:"job_id"`
	JobName          string     `json:"job_name"`
	ServerID         string     `json:"server_id"`
	ServerName       string     `json:"server_name"`
	Status           string     `json:"status"`
	Trigger          string     `json:"trigger"`
	RequestedBy      string     `json:"requested_by"`
	StartedAt        *time.Time `json:"started_at"`
	FinishedAt       time.Time  `json:"finished_at"`
	DurationSeconds  float64    `json:"duration_seconds"`
	TransferType     string     `json:"transfer_type"`
	LogicalBytes     int64      `json:"logical_bytes"`
	TransferredBytes int64      `json:"transferred_bytes"`
	NewObjectBytes   int64      `json:"new_object_bytes"`
	FileCount        int64      `json:"file_count"`
	ChangedFiles     int64      `json:"changed_file_count"`
	WarningCount     int        `json:"warning_count"`
	ErrorCode        string     `json:"error_code"`
	Message          string     `json:"message"`
	RestorePointID   string     `json:"restore_point_id"`
	CreatedAt        time.Time  `json:"created_at"`
	// Detail (single report only).
	Data *ReportData `json:"data,omitempty"`
}

// ReportData is the detail of a report.
type ReportData struct {
	Run     *Run           `json:"run"`
	Sources []ReportSource `json:"sources"`
	Stacks  []string       `json:"stacks"`
}

// ReportSource is a source of the job at the time of the run.
type ReportSource struct {
	Type     string `json:"type"`
	Path     string `json:"path"`
	Critical bool   `json:"critical"`
	Origin   string `json:"origin,omitempty"`
}

// maxReportEvents limits the timeline stored with a report.
const maxReportEvents = 2000

// WriteReport stores the report of a finished run (once per run) and passes
// it to OnReport.
func (e *Engine) WriteReport(ctx context.Context, runID string) error {
	id, err := e.writeReport(ctx, runID)
	if err != nil || id == "" || e.OnReport == nil {
		return err
	}
	if rep, err := e.store.Report(ctx, id); err == nil {
		e.OnReport(ctx, rep)
	}
	return nil
}

// writeReport stores the report; it returns the ID of a new report.
func (e *Engine) writeReport(ctx context.Context, runID string) (string, error) {
	r, err := e.store.Get(ctx, runID)
	if err != nil {
		return "", err
	}
	if !Terminal(r.Status) || r.FinishedAt == nil {
		return "", nil
	}
	data := &ReportData{Run: r, Sources: []ReportSource{}, Stacks: []string{}}
	if len(r.Events) > maxReportEvents {
		r.Events = append(r.Events[:maxReportEvents/2], r.Events[len(r.Events)-maxReportEvents/2:]...)
	}
	r.Progress = nil
	if j, err := e.jobs.Get(ctx, r.JobID); err == nil {
		for _, s := range j.Sources {
			src := ReportSource{Type: s.Type, Path: s.Path, Critical: s.Critical}
			if s.Origin != nil {
				src.Origin = strings.Trim(strings.Join([]string{s.Origin.Project, s.Origin.Service, s.Origin.Volume}, " "), " ")
			}
			data.Sources = append(data.Sources, src)
		}
		for _, st := range j.FollowStacks {
			data.Stacks = append(data.Stacks, st.Project)
		}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	var started any
	dur := 0.0
	if r.StartedAt != nil {
		started = dbtime.Format(*r.StartedAt)
		dur = r.FinishedAt.Sub(*r.StartedAt).Seconds()
	}
	id := ids.New()
	res, err := e.store.db.ExecContext(ctx, `INSERT INTO backup_reports (id, run_id, job_id, job_name, server_id, server_name, status, trigger,
		requested_by, started_at, finished_at, duration_seconds, transfer_type, logical_bytes, transferred_bytes, new_object_bytes, file_count,
		changed_file_count, warning_count, error_code, message, restore_point_id, data_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(run_id) DO NOTHING`,
		id, r.ID, r.JobID, r.JobName, r.ServerID, r.ServerName, r.Status, r.Trigger, r.RequestedBy, started, dbtime.Format(*r.FinishedAt),
		dur, r.TransferType, r.LogicalBytes, r.TransferredBytes, r.NewObjectBytes, r.FileCount, r.ChangedFiles, r.WarningCount, r.ErrorCode,
		r.Message, r.RestorePointID, string(raw), dbtime.Now())
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", nil
	}
	return id, nil
}

// backfillReports writes the reports of finished runs that have none
// (runs of earlier versions, runs interrupted by a restart).
func (e *Engine) backfillReports(ctx context.Context) {
	rows, err := e.store.db.QueryContext(ctx, `SELECT id FROM backup_runs r WHERE r.finished_at IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM backup_reports b WHERE b.run_id = r.id) ORDER BY r.finished_at LIMIT 10000`)
	if err != nil {
		e.log.Warn("backup reports not backfilled", "error", err)
		return
	}
	var list []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			list = append(list, id)
		}
	}
	rows.Close()
	for _, id := range list {
		if ctx.Err() != nil {
			return
		}
		// Reports of past runs are not mailed.
		if _, err := e.writeReport(ctx, id); err != nil && !errors.Is(err, ErrNotFound) {
			e.log.Warn("backup report not written", "run", id, "error", err)
		}
	}
}

// ReportFilter selects reports; empty fields match all.
type ReportFilter struct {
	JobID  string
	Status string // completed, warning, failed (failed, interrupted), canceled
	Since  *time.Time
	Until  *time.Time
	Limit  int
}

const reportColumns = `id, run_id, job_id, job_name, server_id, server_name, status, trigger, requested_by, started_at, finished_at,
	duration_seconds, transfer_type, logical_bytes, transferred_bytes, new_object_bytes, file_count, changed_file_count, warning_count,
	error_code, message, restore_point_id, created_at`

func scanReport(row interface{ Scan(...any) error }, data *string) (*Report, error) {
	var r Report
	var started sql.NullString
	var finished, created string
	dest := []any{&r.ID, &r.RunID, &r.JobID, &r.JobName, &r.ServerID, &r.ServerName, &r.Status, &r.Trigger, &r.RequestedBy, &started,
		&finished, &r.DurationSeconds, &r.TransferType, &r.LogicalBytes, &r.TransferredBytes, &r.NewObjectBytes, &r.FileCount, &r.ChangedFiles,
		&r.WarningCount, &r.ErrorCode, &r.Message, &r.RestorePointID, &created}
	if data != nil {
		dest = append(dest, data)
	}
	if err := row.Scan(dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.StartedAt, r.FinishedAt, r.CreatedAt = dbtime.ParseNull(started), dbtime.Parse(finished), dbtime.Parse(created)
	return &r, nil
}

// Reports lists reports, newest first.
func (st *Store) Reports(ctx context.Context, f ReportFilter) ([]*Report, error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 1000
	}
	q := `SELECT ` + reportColumns + ` FROM backup_reports WHERE 1 = 1`
	var args []any
	if f.JobID != "" {
		q += ` AND job_id = ?`
		args = append(args, f.JobID)
	}
	switch f.Status {
	case "completed":
		q += ` AND status = 'completed' AND warning_count = 0`
	case "warning":
		q += ` AND status = 'completed' AND warning_count > 0`
	case "failed":
		q += ` AND status IN ('failed', 'interrupted')`
	case "canceled":
		q += ` AND status = 'canceled'`
	}
	if f.Since != nil {
		q += ` AND finished_at >= ?`
		args = append(args, dbtime.Format(*f.Since))
	}
	if f.Until != nil {
		q += ` AND finished_at < ?`
		args = append(args, dbtime.Format(*f.Until))
	}
	rows, err := st.db.QueryContext(ctx, q+` ORDER BY finished_at DESC LIMIT ?`, append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Report{}
	for rows.Next() {
		r, err := scanReport(rows, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Report returns one report with its detail.
func (st *Store) Report(ctx context.Context, id string) (*Report, error) {
	var data string
	r, err := scanReport(st.db.QueryRowContext(ctx, `SELECT `+reportColumns+`, data_json FROM backup_reports WHERE id = ?`, id), &data)
	if err != nil {
		return nil, err
	}
	r.Data = &ReportData{}
	json.Unmarshal([]byte(data), r.Data)
	return r, nil
}
