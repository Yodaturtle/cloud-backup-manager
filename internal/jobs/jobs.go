// Package jobs manages backup job definitions and generates the remote
// job plans installed by backup-admin.
package jobs

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/remote"
)

// ErrNotFound means the job does not exist.
var ErrNotFound = errors.New("backup job not found")

// Source is a filesystem source.
type Source struct {
	ID             string   `json:"id"`
	Type           string   `json:"type"`
	Path           string   `json:"path"`
	Recursive      bool     `json:"recursive"`
	Critical       bool     `json:"critical"`
	FollowSymlinks bool     `json:"follow_symlinks"`
	OneFilesystem  bool     `json:"one_filesystem"`
	MissingPolicy  string   `json:"missing_policy"`
	Excludes       []string `json:"excludes"`
	// Origin links a source to discovered Docker resources (drift checks).
	Origin *Origin `json:"origin,omitempty"`
	// Sensitive marks secrets and environment files.
	Sensitive bool `json:"sensitive,omitempty"`
	// Entry is "file" or "dir" as seen when the source was picked (for
	// display only; "" when unknown).
	Entry string `json:"entry,omitempty"`
}

// Origin describes where a Docker-derived source came from.
// Compose services are identified by project and service, not container ID.
type Origin struct {
	Kind      string `json:"kind"` // docker
	Role      string `json:"role"` // compose_file, env_file, secret, config, profile, volume, bind, build (before 0.18.0), dockerfile
	Project   string `json:"project,omitempty"`
	Service   string `json:"service,omitempty"`
	Container string `json:"container,omitempty"`
	Volume    string `json:"volume,omitempty"`
	Target    string `json:"target,omitempty"`
}

// Job is a backup job with its sources.
type Job struct {
	ID             string                `json:"id"`
	ServerID       string                `json:"server_id"`
	ServerName     string                `json:"server_name"`
	Name           string                `json:"name"`
	Description    string                `json:"description"`
	Enabled        bool                  `json:"enabled"`
	RemotePlanHash string                `json:"remote_plan_hash"`
	PlanRevision   int                   `json:"plan_revision"`
	RemoteState    string                `json:"remote_state"`
	Schedule       Schedule              `json:"schedule"`
	Timezone       string                `json:"timezone"`
	Retention      int                   `json:"retention"`
	Hashing        string                `json:"hashing"`
	Compression    string                `json:"compression"`
	BandwidthBps   int64                 `json:"bandwidth_bps"`
	NextRunAt      *time.Time            `json:"next_run_at"`
	Health         string                `json:"health"`
	HealthReason   string                `json:"health_reason"`
	SLAHours       int                   `json:"sla_hours"`
	Consistency    remote.Consistency    `json:"consistency"`
	Artifacts      []remote.PlanArtifact `json:"artifacts"`
	Priority       string                `json:"priority"`
	Sources        []Source              `json:"sources"`
	// FollowStacks are compose projects backed up completely: the runner
	// adds new volumes, bind mounts and files of the project on every run.
	FollowStacks []remote.PlanStack `json:"follow_stacks"`
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
	// Summary fields filled by List/Get.
	LastRun            *RunSummary `json:"last_run"`
	LastRestorePointAt *time.Time  `json:"last_restore_point_at"`
	LastTestRestoreAt  *time.Time  `json:"last_test_restore_at"`
	RestorePointCount  int         `json:"restore_point_count"`
	ActiveRunID        string      `json:"active_run_id,omitempty"`
	// ActiveProgress is filled by the API for a running backup.
	ActiveProgress any `json:"active_progress,omitempty"`
}

// RunSummary is a compact view of the latest run.
type RunSummary struct {
	ID           string     `json:"id"`
	Status       string     `json:"status"`
	StartedAt    *time.Time `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at"`
	WarningCount int        `json:"warning_count"`
	Trigger      string     `json:"trigger"`
}

// Input is the editable part of a job.
type Input struct {
	ServerID     string                `json:"server_id"`
	Name         string                `json:"name"`
	Description  string                `json:"description"`
	Enabled      bool                  `json:"enabled"`
	Schedule     Schedule              `json:"schedule"`
	Timezone     string                `json:"timezone"`
	Retention    int                   `json:"retention"`
	Hashing      string                `json:"hashing"`
	Compression  string                `json:"compression"`
	BandwidthBps int64                 `json:"bandwidth_bps"`
	SLAHours     int                   `json:"sla_hours"`
	Consistency  remote.Consistency    `json:"consistency"`
	Artifacts    []remote.PlanArtifact `json:"artifacts"`
	Priority     string                `json:"priority"`
	Sources      []Source              `json:"sources"`
	FollowStacks []remote.PlanStack    `json:"follow_stacks"`
}

// FieldErrors maps field names to messages.
type FieldErrors map[string]string

func (f FieldErrors) Error() string { return "validation failed" }

// Warning is a non-blocking hint.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Path    string `json:"path,omitempty"`
	Covered string `json:"covered_by,omitempty"`
}

// Validate normalizes the input and returns field errors and warnings.
func (in *Input) Validate() (FieldErrors, []Warning) {
	f := FieldErrors{}
	var warnings []Warning
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 100 {
		f["name"] = "required, at most 100 characters"
	}
	if utf8.RuneCountInString(in.Description) > 1000 {
		f["description"] = "at most 1000 characters"
	}
	if in.Timezone == "" {
		in.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(in.Timezone); err != nil {
		f["timezone"] = "unknown time zone"
	}
	if err := in.Schedule.validate(); err != nil {
		f["schedule"] = err.Error()
	}
	in.Schedule = in.Schedule.normalized()
	if in.Retention < 1 || in.Retention > 1000 {
		f["retention"] = "must be between 1 and 1000"
	}
	if in.Hashing == "" {
		in.Hashing = "balanced"
	}
	if in.Hashing != "balanced" && in.Hashing != "strict" {
		f["hashing"] = "must be balanced or strict"
	}
	if in.Compression == "" {
		in.Compression = "balanced"
	}
	switch in.Compression {
	case "fast", "balanced", "maximum":
	default:
		f["compression"] = "must be fast, balanced or maximum"
	}
	if in.Consistency.Mode == "" {
		in.Consistency.Mode = "live"
	}
	in.Consistency = normalizeConsistency(in.Consistency)
	if err := in.Consistency.Validate(); err != nil {
		f["consistency"] = err.Error()
	}
	if in.SLAHours < 0 || in.SLAHours > 8760 {
		f["sla_hours"] = "must be between 0 and 8760"
	}
	if in.BandwidthBps < 0 || in.BandwidthBps > 10_000*1_000_000 {
		f["bandwidth_bps"] = "invalid bandwidth limit"
	}
	if len(in.Sources) == 0 && len(in.Artifacts) == 0 && len(in.FollowStacks) == 0 {
		f["sources"] = "add at least one source"
	}
	if in.Priority == "" {
		in.Priority = "normal"
	}
	if in.Priority != "normal" && in.Priority != "low" {
		f["priority"] = "must be normal or low"
	}
	if len(in.Artifacts) > 20 {
		f["artifacts"] = "at most 20 artifacts"
	}
	outputs := map[string]bool{}
	for i := range in.Artifacts {
		a := &in.Artifacts[i]
		if !remote.ValidUUID(a.ArtifactID) {
			a.ArtifactID = ids.New()
		}
		a.Name, a.Command, a.CleanupCommand, a.OutputPath, a.Scope = strings.TrimSpace(a.Name), strings.TrimSpace(a.Command),
			strings.TrimSpace(a.CleanupCommand), strings.TrimSpace(a.OutputPath), strings.TrimSpace(a.Scope)
		if a.TimeoutSec == 0 {
			a.TimeoutSec = 1800
		}
		if err := a.Validate(); err != nil {
			f[fmt.Sprintf("artifacts.%d", i)] = err.Error()
		}
		if a.OutputPath != "" && outputs[a.OutputPath] {
			f[fmt.Sprintf("artifacts.%d", i)] = "duplicate output path"
		}
		if a.OutputPath != "" {
			outputs[a.OutputPath] = true
		}
	}
	if len(in.Sources) > 500 {
		f["sources"] = "at most 500 sources"
	}
	// Followed stacks: valid names, one entry per project, sorted.
	if len(in.FollowStacks) > 50 {
		f["follow_stacks"] = "at most 50 followed stacks"
	}
	followed := map[string]bool{}
	var stacks []remote.PlanStack
	for _, st := range in.FollowStacks {
		st.Project = strings.TrimSpace(st.Project)
		if !remote.ValidProjectName(st.Project) {
			f["follow_stacks"] = "invalid project name"
			continue
		}
		if followed[st.Project] {
			continue
		}
		followed[st.Project] = true
		ex := map[string]bool{}
		var list []string
		for _, n := range st.ExcludeServices {
			if n = strings.TrimSpace(n); remote.ValidContainerName(n) && !ex[n] {
				ex[n] = true
				list = append(list, n)
			}
		}
		sort.Strings(list)
		stacks = append(stacks, remote.PlanStack{Project: st.Project, ExcludeServices: list, SkipCaches: true})
	}
	sort.Slice(stacks, func(a, b int) bool { return stacks[a].Project < stacks[b].Project })
	if stacks == nil {
		stacks = []remote.PlanStack{}
	}
	in.FollowStacks = stacks
	seen := map[string]int{}
	for i := range in.Sources {
		s := &in.Sources[i]
		key := fmt.Sprintf("sources.%d", i)
		if s.ID == "" || !remote.ValidUUID(s.ID) {
			s.ID = ids.New()
		}
		s.Type = "filesystem"
		s.Path = strings.TrimSpace(s.Path)
		if s.Entry != "file" && s.Entry != "dir" {
			s.Entry = ""
		}
		if err := remote.ValidSourcePath(s.Path); err != nil {
			f[key+".path"] = err.Error()
			continue
		}
		if s.MissingPolicy == "" {
			s.MissingPolicy = "fail"
		}
		if s.MissingPolicy != "fail" && s.MissingPolicy != "warn" {
			f[key+".missing_policy"] = "must be fail or warn"
		}
		clean := make([]string, 0, len(s.Excludes))
		for _, x := range s.Excludes {
			x = strings.TrimSpace(x)
			if x == "" {
				continue
			}
			if err := remote.ValidExclude(x); err != nil {
				f[key+".excludes"] = "invalid pattern: " + x
			}
			clean = append(clean, x)
		}
		if len(clean) > 200 {
			f[key+".excludes"] = "at most 200 patterns"
		}
		s.Excludes = clean
		if j, dup := seen[s.Path]; dup {
			f[key+".path"] = fmt.Sprintf("duplicate of source %d", j+1)
		}
		seen[s.Path] = i
	}
	for _, a := range in.Sources {
		for _, b := range in.Sources {
			if a.Path != b.Path && a.Recursive && covers(a.Path, b.Path) {
				warnings = append(warnings, Warning{Code: "SOURCE_COVERED", Path: b.Path, Covered: a.Path,
					Message: "This path is already covered by " + a.Path + "."})
			}
		}
	}
	if in.Retention == 1 {
		warnings = append(warnings, Warning{Code: "RETENTION_ONE", Message: "Only one restore point is kept."})
	}
	return f, warnings
}

func covers(parent, child string) bool {
	if parent == "/" {
		return child != "/"
	}
	return strings.HasPrefix(child, parent+"/")
}

// BuildPlan creates the deterministic remote plan and its hash.
func BuildPlan(j *Job) (remote.Plan, []byte, string, error) {
	p := remote.Plan{SchemaVersion: 1, JobID: j.ID, Name: j.Name, Hashing: j.Hashing, Compression: j.Compression,
		BandwidthBps: j.BandwidthBps}
	// Plans without consistency actions, artifacts or low priority stay at
	// schema 1, so older helpers keep running them; anything else needs a
	// helper that understands it.
	if NeedsSchema2(j.Consistency, j.Artifacts, j.Priority) {
		p.SchemaVersion = 2
		if j.Consistency.Mode != "" && j.Consistency.Mode != "live" {
			c := j.Consistency
			p.Consistency = &c
		}
		p.Artifacts = j.Artifacts
		if j.Priority == "low" {
			p.Priority = "low"
		}
		if j.Consistency.Mode == "stacks" {
			p.SchemaVersion = 3
		}
		for _, a := range j.Artifacts {
			if a.OutputPath == "" || a.Scope != "" {
				p.SchemaVersion = 4
			}
		}
	}
	if len(j.FollowStacks) > 0 {
		p.SchemaVersion = 5
		p.Stacks = j.FollowStacks
	}
	followed := map[string]bool{}
	for _, st := range j.FollowStacks {
		followed[st.Project] = true
	}
	for _, s := range j.Sources {
		ex := s.Excludes
		if ex == nil {
			ex = []string{}
		}
		// A followed stack may also lose parts (a removed service or
		// volume): its saved sources are then missing with a warning
		// instead of failing the run.
		missing := s.MissingPolicy
		if s.Origin != nil && s.Origin.Project != "" && followed[s.Origin.Project] {
			missing = "warn"
		}
		p.Sources = append(p.Sources, remote.PlanSource{SourceID: s.ID, Type: "filesystem", Path: path.Clean(s.Path),
			Recursive: s.Recursive, Critical: s.Critical, FollowSymlinks: s.FollowSymlinks, OneFilesystem: s.OneFilesystem,
			MissingPolicy: missing, Excludes: ex})
	}
	if err := p.Validate(); err != nil {
		return p, nil, "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return p, nil, "", err
	}
	sum := sha256.Sum256(raw)
	return p, raw, hex.EncodeToString(sum[:]), nil
}

// NeedsSchema2 reports whether a plan uses features of helper protocol 2.
func NeedsSchema2(c remote.Consistency, artifacts []remote.PlanArtifact, priority string) bool {
	return (c.Mode != "" && c.Mode != "live") || len(artifacts) > 0 || priority == "low"
}

// StackRules returns the consistency behavior as per-stack rules, also for
// the legacy single-stack modes.
func StackRules(c remote.Consistency) []remote.StackRule {
	switch c.Mode {
	case "stacks":
		return c.Stacks
	case "stop_compose":
		return []remote.StackRule{{Project: c.Project, Mode: "stop_compose"}}
	case "stop_containers":
		return []remote.StackRule{{Mode: "stop_containers", Containers: c.Containers}}
	}
	return nil
}

// Definition wraps the plan into the document installed by backup-admin.
// recipient is the transport public key of this installation; the remote
// runner encrypts packages of the job to it and to nothing else.
func Definition(j *Job, planRaw []byte, planHash string, revision int, recipient string) ([]byte, error) {
	if !remote.ValidRecipient(recipient) {
		return nil, errors.New("invalid transport recipient")
	}
	return json.Marshal(remote.JobDefinition{Format: 1, JobID: j.ID, Revision: revision, PlanHash: planHash, Recipient: recipient, Plan: planRaw})
}

// Store persists jobs.
type Store struct{ db *sql.DB }

// NewStore creates a store.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

const jobColumns = `j.id, j.server_id, s.name, j.name, j.description, j.enabled, j.remote_plan_hash, j.plan_revision, j.remote_state,
	j.schedule_type, j.schedule_data_json, j.timezone, j.retention_restore_points, j.hashing_mode, j.compression_mode,
	j.bandwidth_limit_bps, j.next_run_at, j.health, j.health_reason, j.sla_hours, j.consistency_json, j.last_test_restore_at, j.artifacts_json, j.resource_priority, j.follow_stacks_json, j.created_at, j.updated_at,
	(SELECT COUNT(*) FROM restore_points r WHERE r.job_id = j.id AND r.status = 'available'),
	(SELECT MAX(created_at) FROM restore_points r WHERE r.job_id = j.id AND r.status = 'available')`

func scanJob(row interface{ Scan(...any) error }) (*Job, error) {
	var j Job
	var stype, sdata, created, updated, consistency, artifacts, follow string
	var next, lastRP, lastTest sql.NullString
	if err := row.Scan(&j.ID, &j.ServerID, &j.ServerName, &j.Name, &j.Description, &j.Enabled, &j.RemotePlanHash, &j.PlanRevision,
		&j.RemoteState, &stype, &sdata, &j.Timezone, &j.Retention, &j.Hashing, &j.Compression, &j.BandwidthBps, &next, &j.Health,
		&j.HealthReason, &j.SLAHours, &consistency, &lastTest, &artifacts, &j.Priority, &follow, &created, &updated, &j.RestorePointCount, &lastRP); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	json.Unmarshal([]byte(sdata), &j.Schedule)
	json.Unmarshal([]byte(consistency), &j.Consistency)
	j.Artifacts = []remote.PlanArtifact{}
	json.Unmarshal([]byte(artifacts), &j.Artifacts)
	j.FollowStacks = []remote.PlanStack{}
	json.Unmarshal([]byte(follow), &j.FollowStacks)
	if j.Consistency.Mode == "" {
		j.Consistency.Mode = "live"
	}
	j.Schedule.Type = stype
	j.CreatedAt = dbtime.Parse(created)
	j.UpdatedAt = dbtime.Parse(updated)
	j.NextRunAt = dbtime.ParseNull(next)
	j.LastRestorePointAt = dbtime.ParseNull(lastRP)
	j.LastTestRestoreAt = dbtime.ParseNull(lastTest)
	return &j, nil
}

func (st *Store) loadSources(ctx context.Context, j *Job) error {
	rows, err := st.db.QueryContext(ctx, `SELECT id, source_config_json FROM job_sources WHERE job_id = ? ORDER BY sort_order`, j.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	j.Sources = []Source{}
	for rows.Next() {
		var id, cfg string
		if err := rows.Scan(&id, &cfg); err != nil {
			return err
		}
		var s Source
		if err := json.Unmarshal([]byte(cfg), &s); err != nil {
			return err
		}
		s.ID, s.Type = id, "filesystem"
		if s.Excludes == nil {
			s.Excludes = []string{}
		}
		j.Sources = append(j.Sources, s)
	}
	return rows.Err()
}

func (st *Store) loadLastRun(ctx context.Context, j *Job) {
	var r RunSummary
	var started, finished sql.NullString
	err := st.db.QueryRowContext(ctx, `SELECT id, status, started_at, finished_at, trigger,
		(SELECT COUNT(*) FROM run_events e WHERE e.run_id = backup_runs.id AND e.level = 'warning')
		FROM backup_runs WHERE job_id = ? ORDER BY created_at DESC LIMIT 1`, j.ID).Scan(&r.ID, &r.Status, &started, &finished, &r.Trigger, &r.WarningCount)
	if err == nil {
		r.StartedAt, r.FinishedAt = dbtime.ParseNull(started), dbtime.ParseNull(finished)
		j.LastRun = &r
	}
	st.db.QueryRowContext(ctx, `SELECT id FROM backup_runs WHERE job_id = ? AND status NOT IN ('completed', 'failed', 'canceled', 'interrupted')
		ORDER BY created_at DESC LIMIT 1`, j.ID).Scan(&j.ActiveRunID)
}

// Get returns a job with sources.
func (st *Store) Get(ctx context.Context, id string) (*Job, error) {
	j, err := scanJob(st.db.QueryRowContext(ctx, `SELECT `+jobColumns+` FROM backup_jobs j JOIN servers s ON s.id = j.server_id WHERE j.id = ?`, id))
	if err != nil {
		return nil, err
	}
	if err := st.loadSources(ctx, j); err != nil {
		return nil, err
	}
	st.loadLastRun(ctx, j)
	return j, nil
}

// List returns all jobs, optionally filtered by server.
func (st *Store) List(ctx context.Context, serverID string) ([]*Job, error) {
	q := `SELECT ` + jobColumns + ` FROM backup_jobs j JOIN servers s ON s.id = j.server_id`
	var args []any
	if serverID != "" {
		q += ` WHERE j.server_id = ?`
		args = append(args, serverID)
	}
	rows, err := st.db.QueryContext(ctx, q+` ORDER BY lower(j.name)`, args...)
	if err != nil {
		return nil, err
	}
	var out []*Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, j)
	}
	rows.Close()
	for _, j := range out {
		if err := st.loadSources(ctx, j); err != nil {
			return nil, err
		}
		st.loadLastRun(ctx, j)
	}
	return out, rows.Err()
}

// Save inserts or replaces a job and its sources in one transaction.
func (st *Store) Save(ctx context.Context, j *Job, isNew bool) error {
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := dbtime.Now()
	sdata, _ := json.Marshal(j.Schedule)
	cdata, _ := json.Marshal(j.Consistency)
	if j.Artifacts == nil {
		j.Artifacts = []remote.PlanArtifact{}
	}
	adata, _ := json.Marshal(j.Artifacts)
	if j.FollowStacks == nil {
		j.FollowStacks = []remote.PlanStack{}
	}
	fdata, _ := json.Marshal(j.FollowStacks)
	if j.Priority == "" {
		j.Priority = "normal"
	}
	var next any
	if j.NextRunAt != nil {
		next = dbtime.Format(*j.NextRunAt)
	}
	if isNew {
		_, err = tx.ExecContext(ctx, `INSERT INTO backup_jobs (id, server_id, name, description, enabled, remote_plan_hash, plan_revision,
			remote_state, schedule_type, schedule_data_json, timezone, retention_restore_points, hashing_mode, compression_mode,
			bandwidth_limit_bps, sla_hours, consistency_json, artifacts_json, resource_priority, follow_stacks_json, next_run_at, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			j.ID, j.ServerID, j.Name, j.Description, j.Enabled, j.RemotePlanHash, j.PlanRevision, j.RemoteState, j.Schedule.Type,
			string(sdata), j.Timezone, j.Retention, j.Hashing, j.Compression, j.BandwidthBps, j.SLAHours, string(cdata), string(adata), j.Priority,
			string(fdata), next, now, now)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE backup_jobs SET name = ?, description = ?, enabled = ?, remote_plan_hash = ?, plan_revision = ?,
			remote_state = ?, schedule_type = ?, schedule_data_json = ?, timezone = ?, retention_restore_points = ?, hashing_mode = ?,
			compression_mode = ?, bandwidth_limit_bps = ?, sla_hours = ?, consistency_json = ?, artifacts_json = ?, resource_priority = ?,
			follow_stacks_json = ?, next_run_at = ?, updated_at = ? WHERE id = ?`,
			j.Name, j.Description, j.Enabled, j.RemotePlanHash, j.PlanRevision, j.RemoteState, j.Schedule.Type, string(sdata),
			j.Timezone, j.Retention, j.Hashing, j.Compression, j.BandwidthBps, j.SLAHours, string(cdata), string(adata), j.Priority, string(fdata), next, now, j.ID)
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM job_sources WHERE job_id = ?`, j.ID); err != nil {
		return err
	}
	for i, s := range j.Sources {
		cfg, _ := json.Marshal(s)
		if _, err := tx.ExecContext(ctx, `INSERT INTO job_sources (id, job_id, source_type, source_config_json, sort_order, created_at, updated_at)
			VALUES (?, ?, 'filesystem', ?, ?, ?, ?)`, s.ID, j.ID, string(cfg), i, now, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetEnabled toggles a job and its next run time.
func (st *Store) SetEnabled(ctx context.Context, id string, enabled bool, next *time.Time) error {
	var n any
	if next != nil {
		n = dbtime.Format(*next)
	}
	_, err := st.db.ExecContext(ctx, `UPDATE backup_jobs SET enabled = ?, next_run_at = ?, updated_at = ? WHERE id = ?`, enabled, n, dbtime.Now(), id)
	return err
}

// SetNextRun stores the next scheduled execution.
func (st *Store) SetNextRun(ctx context.Context, id string, next *time.Time) error {
	var n any
	if next != nil {
		n = dbtime.Format(*next)
	}
	_, err := st.db.ExecContext(ctx, `UPDATE backup_jobs SET next_run_at = ? WHERE id = ?`, n, id)
	return err
}

// SetHealth stores the job health and the reason code.
func (st *Store) SetHealth(ctx context.Context, id, health, reason string) error {
	_, err := st.db.ExecContext(ctx, `UPDATE backup_jobs SET health = ?, health_reason = ? WHERE id = ?`, health, reason, id)
	return err
}

// GraceHours returns how long after a scheduled time a successful backup
// may still be missing before the job is reported: the
// configured value or, automatically, a quarter of the schedule interval,
// at least 1 and at most 24 hours. For manual jobs the configured value is
// the maximum age of the newest restore point (0 = no check).
func GraceHours(j *Job) int {
	if j.SLAHours > 0 {
		return j.SLAHours
	}
	if j.Schedule.Type == "manual" {
		return 0
	}
	loc, err := time.LoadLocation(j.Timezone)
	if err != nil {
		loc = time.UTC
	}
	// Smallest gap of the next executions (the strictest interval).
	t := time.Now()
	gap := time.Duration(0)
	prev, ok := j.Schedule.Next(t, loc)
	for i := 0; ok && i < 14; i++ {
		next, ok2 := j.Schedule.Next(prev, loc)
		if !ok2 {
			break
		}
		if d := next.Sub(prev); gap == 0 || d < gap {
			gap = d
		}
		prev = next
	}
	if gap == 0 {
		return 0
	}
	h := int(gap / 4 / time.Hour)
	return min(max(h, 1), 24)
}

// EffectiveSLA is kept for API compatibility (effective_sla_hours).
func EffectiveSLA(j *Job) int { return GraceHours(j) }

// Missed reports scheduled executions after since (the newest restore
// point, or the job's creation) that should have produced a restore point
// by now, i.e. whose time plus the grace period has passed. It returns the
// first missed time and the number of missed executions (capped at 2).
// Manual jobs with a configured value count one miss per elapsed period.
func Missed(j *Job, since, now time.Time) (time.Time, int) {
	grace := time.Duration(GraceHours(j)) * time.Hour
	if j.Schedule.Type == "manual" {
		if grace == 0 || now.Sub(since) <= grace {
			return time.Time{}, 0
		}
		n := 1
		if now.Sub(since) > 2*grace {
			n = 2
		}
		return since.Add(grace), n
	}
	loc, err := time.LoadLocation(j.Timezone)
	if err != nil {
		loc = time.UTC
	}
	var first time.Time
	n := 0
	t := since
	for n < 2 {
		next, ok := j.Schedule.Next(t, loc)
		if !ok || next.Add(grace).After(now) {
			break
		}
		if n == 0 {
			first = next
		}
		n++
		t = next
	}
	return first, n
}

// SetRemotePlan records that the plan with the given hash is installed.
func (st *Store) SetRemotePlan(ctx context.Context, id, hash string) error {
	_, err := st.db.ExecContext(ctx, `UPDATE backup_jobs SET remote_plan_hash = ?, remote_state = 'installed', updated_at = ? WHERE id = ?`,
		hash, dbtime.Now(), id)
	return err
}

// SetRemoteState marks the remote plan as installed or removed.
func (st *Store) SetRemoteState(ctx context.Context, id, state string) error {
	_, err := st.db.ExecContext(ctx, `UPDATE backup_jobs SET remote_state = ?, updated_at = ? WHERE id = ?`, state, dbtime.Now(), id)
	return err
}

// Delete removes a job (runs and restore point rows cascade).
func (st *Store) Delete(ctx context.Context, id string) error {
	_, err := st.db.ExecContext(ctx, `DELETE FROM backup_jobs WHERE id = ?`, id)
	return err
}

// Due returns enabled jobs whose next run time has passed.
func (st *Store) Due(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := st.db.QueryContext(ctx, `SELECT id FROM backup_jobs WHERE enabled = 1 AND remote_state = 'installed'
		AND next_run_at IS NOT NULL AND next_run_at <= ?`, dbtime.Format(now))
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

// SortWarnings gives warnings a stable order for the API.
func SortWarnings(w []Warning) []Warning {
	sort.Slice(w, func(i, j int) bool { return w[i].Path < w[j].Path })
	return w
}

// normalizeConsistency drops fields that do not belong to the mode.
func normalizeConsistency(c remote.Consistency) remote.Consistency {
	out := remote.Consistency{Mode: c.Mode}
	switch c.Mode {
	case "hook":
		out.PreCommand, out.PostCommand, out.HookTimeoutSec, out.Sensitive = strings.TrimSpace(c.PreCommand), strings.TrimSpace(c.PostCommand),
			c.HookTimeoutSec, c.Sensitive
		if out.HookTimeoutSec == 0 {
			out.HookTimeoutSec = 1800
		}
	case "stop_containers":
		seen := map[string]bool{}
		for _, n := range c.Containers {
			if n = strings.TrimSpace(n); n != "" && !seen[n] {
				seen[n] = true
				out.Containers = append(out.Containers, n)
			}
		}
		sort.Strings(out.Containers)
	case "stop_compose":
		out.Project = strings.TrimSpace(c.Project)
	case "stacks":
		// Live rules change nothing and are dropped; containers are
		// de-duplicated and everything is sorted for a stable plan hash.
		out.PreCommand, out.PostCommand, out.HookTimeoutSec, out.Sensitive = strings.TrimSpace(c.PreCommand), strings.TrimSpace(c.PostCommand),
			c.HookTimeoutSec, c.Sensitive
		if out.PreCommand == "" && out.PostCommand == "" {
			out.HookTimeoutSec, out.Sensitive = 0, false
		} else if out.HookTimeoutSec == 0 {
			out.HookTimeoutSec = 1800
		}
		for _, r := range c.Stacks {
			r.Project = strings.TrimSpace(r.Project)
			if r.Mode == "live" {
				continue
			}
			if r.Mode == "stop_containers" {
				seen := map[string]bool{}
				var names []string
				for _, n := range r.Containers {
					if n = strings.TrimSpace(n); n != "" && !seen[n] {
						seen[n] = true
						names = append(names, n)
					}
				}
				sort.Strings(names)
				r.Containers = names
			} else {
				r.Containers = nil
			}
			out.Stacks = append(out.Stacks, r)
		}
		sort.Slice(out.Stacks, func(i, j int) bool { return out.Stacks[i].Project < out.Stacks[j].Project })
		if len(out.Stacks) == 0 && out.PreCommand == "" && out.PostCommand == "" {
			return remote.Consistency{Mode: "live"}
		}
	}
	return out
}
