package engine

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/notify"
	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/repo"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/sshx"
)

// Restore statuses.
const (
	RestoreQueued    = "queued"
	RestoreRunning   = "running"
	RestoreCompleted = "completed"
	RestoreFailed    = "failed"
	RestoreCanceled  = "canceled"
)

// RestoreRequest is the input of the restore wizard.
type RestoreRequest struct {
	RestorePointID string   `json:"restore_point_id"`
	Scope          string   `json:"scope"` // job, sources, paths, stacks
	Paths          []string `json:"paths"`
	// Stacks are the compose projects of scope "stacks".
	Stacks         []string `json:"stacks"`
	TargetServerID string   `json:"target_server_id"`
	PathMode       string   `json:"path_mode"` // original, alternate
	AlternateRoot  string   `json:"alternate_root"`
	Conflict       string   `json:"conflict"`
	Mirror         bool     `json:"mirror"`
	Verify         string   `json:"verify"` // auto, full, sample, none
	VerifyBefore   bool     `json:"verify_before"`
	SafetyBackup   bool     `json:"safety_backup"`
	StopContainers bool     `json:"stop_containers"`
	StartCompose   bool     `json:"start_compose"`
	Confirm        bool     `json:"confirm"`
	// cleanupAfter removes the restored data again (test restore only).
	cleanupAfter bool
}

// Restore is a restore record.
type Restore struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	RestorePointID string          `json:"restore_point_id"`
	JobID          string          `json:"job_id"`
	JobName        string          `json:"job_name"`
	TargetServerID string          `json:"target_server_id"`
	TargetName     string          `json:"target_name"`
	Status         string          `json:"status"`
	Phase          string          `json:"phase"`
	Options        json.RawMessage `json:"options"`
	Preview        json.RawMessage `json:"preview"`
	Result         json.RawMessage `json:"result"`
	ErrorCode      string          `json:"error_code"`
	Message        string          `json:"message"`
	SafetyRunID    string          `json:"safety_run_id"`
	CreatedBy      string          `json:"created_by"`
	CreatedAt      time.Time       `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
	Events         []Event         `json:"events,omitempty"`
}

// restoreState tracks running restores and server maintenance locks.
type restoreState struct {
	mu      sync.Mutex
	locked  map[string]string // server id -> restore id
	cancels map[string]context.CancelFunc
}

// ServerLocked reports whether a restore holds the maintenance lock.
func (e *Engine) ServerLocked(serverID string) bool {
	e.restores.mu.Lock()
	defer e.restores.mu.Unlock()
	return e.restores.locked[serverID] != ""
}

// ErrMaintenance is returned while a restore runs on the server.
var ErrMaintenance = &RunError{Code: "SERVER_MAINTENANCE", Message: "a restore is running on this server"}

func (e *Engine) lockServer(serverID, restoreID string) bool {
	e.restores.mu.Lock()
	defer e.restores.mu.Unlock()
	if e.restores.locked[serverID] != "" {
		return false
	}
	e.restores.locked[serverID] = restoreID
	return true
}

func (e *Engine) unlockServer(serverID string) {
	e.restores.mu.Lock()
	delete(e.restores.locked, serverID)
	e.restores.mu.Unlock()
	e.poke()
}

// restorePlan resolves a request into selection prefixes and options.
func (e *Engine) restorePlan(ctx context.Context, req *RestoreRequest) (*RestorePoint, *jobs.Job, []string, remote.RestoreOptions, error) {
	f := jobs.FieldErrors{}
	rp, err := e.store.GetRestorePoint(ctx, req.RestorePointID)
	if err != nil || rp.Status == "deleted" {
		return nil, nil, nil, remote.RestoreOptions{}, jobs.FieldErrors{"restore_point_id": "unknown restore point"}
	}
	j, err := e.jobs.Get(ctx, rp.JobID)
	if err != nil {
		return nil, nil, nil, remote.RestoreOptions{}, err
	}
	if req.TargetServerID == "" {
		req.TargetServerID = j.ServerID
	}
	var prefixes []string
	var stacks []PointStack
	switch req.Scope {
	case "job":
	case "sources", "paths":
		if len(req.Paths) == 0 {
			f["paths"] = "select at least one entry"
		}
		for _, p := range req.Paths {
			if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
				f["paths"] = "paths must be absolute"
			}
		}
		prefixes = req.Paths
	case "stacks":
		if len(req.Stacks) == 0 {
			f["stacks"] = "select at least one compose project"
			break
		}
		sel, err := e.StackSelection(ctx, rp.ID, req.Stacks)
		if err != nil {
			var fe jobs.FieldErrors
			if errors.As(err, &fe) {
				for k, v := range fe {
					f[k] = v
				}
				break
			}
			return nil, nil, nil, remote.RestoreOptions{}, err
		}
		stacks = sel
		for _, st := range sel {
			for _, it := range st.Parts {
				prefixes = append(prefixes, it.Path)
			}
		}
	default:
		f["scope"] = "must be job, sources, paths or stacks"
	}
	opts := remote.RestoreOptions{Conflict: req.Conflict, Mirror: req.Mirror, CleanupAfter: req.cleanupAfter}
	if opts.Conflict == "" {
		opts.Conflict = "overwrite"
	}
	switch req.PathMode {
	case "original", "":
		if !req.Confirm && req.Conflict != "skip" {
			f["confirm"] = "restoring to original paths needs a confirmation"
		}
	case "alternate":
		root := strings.TrimSuffix(strings.TrimSpace(req.AlternateRoot), "/")
		if remote.ValidSourcePath(root) != nil || root == "" {
			f["alternate_root"] = "must be an absolute path outside system areas"
		}
		opts.AlternateRoot = root
	default:
		f["path_mode"] = "must be original or alternate"
	}
	if req.Mirror {
		if !req.Confirm {
			f["confirm"] = "mirror mode needs a confirmation"
		}
		// Mirror roots are the selected source roots/paths.
		if len(prefixes) > 0 {
			opts.MirrorRoots = prefixes
		} else {
			for _, s := range j.Sources {
				opts.MirrorRoots = append(opts.MirrorRoots, s.Path)
			}
		}
		for _, r := range opts.MirrorRoots {
			if r == "/" {
				f["mirror"] = "mirror mode is not possible for the root directory"
			}
		}
	}
	opts.Verify = req.Verify
	if opts.Verify == "" || opts.Verify == "auto" {
		// Full verification for small restores, a sample for large ones.
		opts.Verify = "sample"
		if rp.LogicalBytes <= 2<<30 {
			opts.Verify = "full"
		}
	}
	sameServer := req.TargetServerID == j.ServerID
	if req.StopContainers && sameServer && opts.AlternateRoot == "" && req.Scope == "stacks" {
		// A whole stack is restored: only its project is stopped.
		for _, st := range stacks {
			opts.StopProjects = append(opts.StopProjects, st.Project)
		}
	} else if req.StopContainers && sameServer && opts.AlternateRoot == "" {
		for _, r := range jobs.StackRules(j.Consistency) {
			switch r.Mode {
			case "stop_containers":
				opts.StopContainers = append(opts.StopContainers, r.Containers...)
			case "stop_compose":
				opts.StopProjects = append(opts.StopProjects, r.Project)
			}
		}
	}
	if opts.AlternateRoot == "" && req.StartCompose && req.Scope == "stacks" {
		for _, st := range stacks {
			c := remote.ComposeStart{Project: st.Project, WorkingDir: st.WorkingDir, Files: st.ComposeFiles}
			if len(c.Files) > 0 && c.WorkingDir != "" {
				opts.StartCompose = append(opts.StartCompose, c)
			}
		}
	} else if opts.AlternateRoot == "" && req.StartCompose {
		// Compose projects whose files are part of the selection.
		byProject := map[string]*remote.ComposeStart{}
		var order []string
		for _, s := range j.Sources {
			o := s.Origin
			if o == nil || o.Role != "compose_file" || o.Project == "" || !selectedPath(s.Path, prefixes) || !remote.ValidProjectName(o.Project) {
				continue
			}
			c := byProject[o.Project]
			if c == nil {
				c = &remote.ComposeStart{Project: o.Project, WorkingDir: path.Dir(s.Path)}
				byProject[o.Project] = c
				order = append(order, o.Project)
			}
			c.Files = append(c.Files, s.Path)
		}
		for _, p := range order {
			opts.StartCompose = append(opts.StartCompose, *byProject[p])
		}
	}
	if opts.AlternateRoot == "" {
		for _, st := range stacks {
			for _, it := range st.Parts {
				if it.Role == "volume" && it.Volume != "" && remote.ValidContainerName(it.Volume) {
					opts.Volumes = append(opts.Volumes, remote.RestoreVolume{Name: it.Volume, Mountpoint: it.Path})
				}
			}
		}
		for _, s := range j.Sources {
			if s.Origin != nil && s.Origin.Role == "volume" && s.Origin.Volume != "" && remote.ValidContainerName(s.Origin.Volume) && selectedPath(s.Path, prefixes) {
				opts.Volumes = append(opts.Volumes, remote.RestoreVolume{Name: s.Origin.Volume, Mountpoint: s.Path})
			}
		}
		// Volumes that a followed stack added on its own are known from the
		// last Docker scan of the job's server.
		if len(j.FollowStacks) > 0 && e.docker != nil {
			if scan, _, err := e.docker.Get(ctx, j.ServerID); err == nil && scan != nil {
				known := map[string]bool{}
				for _, v := range opts.Volumes {
					known[v.Name] = true
				}
				for _, st := range j.FollowStacks {
					for _, part := range remote.StackParts(st, scan.Containers, nil) {
						if part.Role == "volume" && part.Volume != "" && !known[part.Volume] && remote.ValidContainerName(part.Volume) && selectedPath(part.Path, prefixes) {
							known[part.Volume] = true
							opts.Volumes = append(opts.Volumes, remote.RestoreVolume{Name: part.Volume, Mountpoint: part.Path})
						}
					}
				}
			}
		}
	}
	// Each volume once.
	vols := opts.Volumes[:0]
	seenVol := map[string]bool{}
	for _, v := range opts.Volumes {
		if !seenVol[v.Name] {
			seenVol[v.Name] = true
			vols = append(vols, v)
		}
	}
	opts.Volumes = vols
	if srv, err := e.servers.Store().Get(ctx, req.TargetServerID); err != nil {
		f["target_server_id"] = "unknown server"
	} else if srv.SetupState != servers.SetupReady {
		f["target_server_id"] = "the target server needs the remote helper"
	} else if srv.HelperStatus != servers.HelperCurrent {
		f["target_server_id"] = "update the remote helper of this server first"
	}
	if len(f) > 0 {
		return nil, nil, nil, opts, f
	}
	return rp, j, prefixes, opts, nil
}

func selectedPath(p string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, pre := range prefixes {
		if p == pre || strings.HasPrefix(p, pre+"/") || strings.HasPrefix(pre, p+"/") {
			return true
		}
	}
	return false
}

// transfer builds the encrypted package for the target's recipient,
// uploads it as the normal user and runs backup-admin restore.
func (e *Engine) transfer(ctx context.Context, a audit.Actor, restoreID string, rp *RestorePoint, prefixes []string,
	opts remote.RestoreOptions, targetID, mode string, v any, progress func(string, map[string]any)) error {
	var init struct {
		Recipient string `json:"recipient"`
	}
	if err := e.servers.AdminCall(ctx, a, targetID, "restore-init --restore "+restoreID, &init); err != nil {
		return err
	}
	defer e.servers.AdminCall(context.WithoutCancel(ctx), a, targetID, "restore-cleanup --restore "+restoreID, nil)
	tmp, err := os.CreateTemp(e.repo.Root()+"/temp", "restore-")
	if err != nil {
		os.MkdirAll(e.repo.Root()+"/temp", 0o700)
		if tmp, err = os.CreateTemp(e.repo.Root()+"/temp", "restore-"); err != nil {
			return err
		}
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	stats, err := e.repo.BuildRestorePackage(ctx, rp.JobID, rp.ID, prefixes, remote.RestorePlan{Format: 1, RestoreID: restoreID, Options: opts},
		init.Recipient, mode == "preview", io.MultiWriter(tmp, h))
	if err != nil {
		return err
	}
	if mode == "apply" {
		progress("package_built", map[string]any{"files": stats.Files, "bytes": stats.Bytes, "objects": stats.Objects})
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	dir, file, err := e.servers.UploadStream(ctx, targetID, "restore.age", tmp)
	if err != nil {
		return err
	}
	defer e.servers.RemoveUpload(context.WithoutCancel(ctx), targetID, dir)
	if mode == "apply" {
		progress("uploaded", nil)
	}
	return e.servers.AdminCall(ctx, a, targetID, fmt.Sprintf("restore --restore %s --package %s --sha256 %s --mode %s",
		restoreID, sshx.ShellQuote(file), hex.EncodeToString(h.Sum(nil)), mode), v)
}

// PreviewRestore computes the restore preview on the target.
func (e *Engine) PreviewRestore(ctx context.Context, a audit.Actor, req RestoreRequest) (*remote.RestorePreview, error) {
	req.Confirm = true // the preview writes nothing
	rp, _, prefixes, opts, err := e.restorePlan(ctx, &req)
	if err != nil {
		return nil, err
	}
	var pv remote.RestorePreview
	if err := e.transfer(ctx, a, ids.New(), rp, prefixes, opts, req.TargetServerID, "preview", &pv, nil); err != nil {
		return nil, err
	}
	return &pv, nil
}

// StartRestore validates the request and runs the restore in the
// background. The acting user's privileged session is used.
func (e *Engine) StartRestore(ctx context.Context, a audit.Actor, req RestoreRequest, kind string) (*Restore, error) {
	rp, j, prefixes, opts, err := e.restorePlan(ctx, &req)
	if err != nil {
		return nil, err
	}
	if e.ServerLocked(req.TargetServerID) {
		return nil, ErrMaintenance
	}
	id := ids.New()
	optRaw, _ := json.Marshal(map[string]any{"request": req, "options": opts})
	now := dbtime.Now()
	if _, err := e.store.db.ExecContext(ctx, `INSERT INTO restores (id, kind, restore_point_id, job_id, target_server_id, status, options_json,
		created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, kind, rp.ID, j.ID, req.TargetServerID, RestoreQueued, string(optRaw),
		a.Username, now); err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancel(context.Background())
	e.restores.mu.Lock()
	e.restores.cancels[id] = cancel
	e.restores.mu.Unlock()
	e.audit.Record(ctx, audit.Event{Actor: a, Action: "restore.started", Category: audit.CategoryRestore, EntityType: "restore", EntityID: id,
		Success: true, Metadata: map[string]any{"restore_point_id": rp.ID, "job_id": j.ID, "target_server_id": req.TargetServerID,
			"kind": kind, "alternate_root": opts.AlternateRoot, "mirror": opts.Mirror, "scope": req.Scope}})
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer cancel()
		e.runRestore(rctx, a, id, kind, rp, j, prefixes, opts, req)
	}()
	return e.GetRestore(ctx, id)
}

func (e *Engine) restoreEvent(id, level, code string, params map[string]any, msg string) {
	if params == nil {
		params = map[string]any{}
	}
	raw, _ := json.Marshal(params)
	e.store.db.Exec(`INSERT INTO restore_events (restore_id, created_at, level, code, params_json, message) VALUES (?, ?, ?, ?, ?, ?)`,
		id, dbtime.Now(), level, code, string(raw), truncate(msg, 1000))
}

func (e *Engine) restorePhase(id, phase string) {
	e.store.db.Exec(`UPDATE restores SET status = ?, phase = ?, started_at = COALESCE(started_at, ?) WHERE id = ?`, RestoreRunning, phase, dbtime.Now(), id)
}

func (e *Engine) runRestore(ctx context.Context, a audit.Actor, id, kind string, rp *RestorePoint, j *jobs.Job, prefixes []string,
	opts remote.RestoreOptions, req RestoreRequest) {
	finish := func(status, code, msg string, result any) {
		raw, _ := json.Marshal(result)
		if result == nil {
			raw = []byte("{}")
		}
		e.store.db.Exec(`UPDATE restores SET status = ?, error_code = ?, message = ?, result_json = ?, finished_at = ? WHERE id = ?`,
			status, code, truncate(msg, 1000), string(raw), dbtime.Now(), id)
		level := "info"
		if status != RestoreCompleted {
			level = "error"
		}
		e.restoreEvent(id, level, "restore_"+status, map[string]any{"code": code}, msg)
		if status == RestoreFailed {
			e.notify.Raise(context.Background(), "restore_failed", "restore", id, notify.Message{Entity: j.Name, Detail: code + ": " + msg, Link: "/restores/" + id})
		}
		e.audit.Record(context.Background(), audit.Event{Actor: a, Action: "restore.finished", Category: audit.CategoryRestore, EntityType: "restore",
			EntityID: id, Success: status == RestoreCompleted, Metadata: map[string]any{"status": status, "code": code, "kind": kind}})
		e.restores.mu.Lock()
		delete(e.restores.cancels, id)
		e.restores.mu.Unlock()
	}
	e.restoreEvent(id, "info", "restore_queued", nil, "Restore queued")
	// Verify before restore.
	if req.VerifyBefore && rp.Verification != VerifyOK {
		e.restorePhase(id, "verifying")
		res, err := e.repo.Verify(ctx, rp.JobID, rp.ID, true, nil)
		if err != nil || !res.OK {
			finish(RestoreFailed, "RESTORE_POINT_DAMAGED", "the restore point failed verification", res)
			return
		}
		e.restoreEvent(id, "info", "verified", map[string]any{"objects": res.Objects}, "Restore point verified")
	}
	// Safety backup of the current state.
	if req.SafetyBackup && kind == "restore" && req.TargetServerID == j.ServerID && opts.AlternateRoot == "" {
		e.restorePhase(id, "safety_backup")
		run, err := e.Enqueue(ctx, j.ID, "manual", a.Username, "Safety backup before restore", false)
		if err != nil {
			finish(RestoreFailed, "SAFETY_BACKUP_FAILED", "the safety backup could not be started: "+err.Error(), nil)
			return
		}
		e.store.db.Exec(`UPDATE restores SET safety_run_id = ? WHERE id = ?`, run.ID, id)
		for {
			select {
			case <-ctx.Done():
				e.Cancel(context.Background(), run.ID)
				finish(RestoreCanceled, "RESTORE_CANCELED", "canceled during the safety backup", nil)
				return
			case <-time.After(time.Second):
			}
			r, err := e.store.Get(context.Background(), run.ID)
			if err == nil && Terminal(r.Status) {
				if r.Status != StatusCompleted {
					finish(RestoreFailed, "SAFETY_BACKUP_FAILED", "the safety backup failed: "+r.Message, nil)
					return
				}
				e.restoreEvent(id, "info", "safety_backup_done", map[string]any{"run_id": run.ID}, "Safety backup completed")
				break
			}
		}
	}
	// Maintenance lock: no backups, job changes or helper updates meanwhile.
	for !e.lockServer(req.TargetServerID, id) {
		select {
		case <-ctx.Done():
			finish(RestoreCanceled, "RESTORE_CANCELED", "canceled while waiting", nil)
			return
		case <-time.After(2 * time.Second):
		}
	}
	defer e.unlockServer(req.TargetServerID)
	// Wait for backups that are still running on the target.
	for e.serverRuns(req.TargetServerID) > 0 {
		select {
		case <-ctx.Done():
			finish(RestoreCanceled, "RESTORE_CANCELED", "canceled while waiting", nil)
			return
		case <-time.After(2 * time.Second):
		}
	}
	e.restorePhase(id, "transferring")
	var result remote.RestoreResult
	err := e.transfer(ctx, a, id, rp, prefixes, opts, req.TargetServerID, "apply", &result, func(code string, p map[string]any) {
		e.restoreEvent(id, "info", code, p, code)
	})
	if err != nil {
		code, msg, _ := classify(err)
		if ctx.Err() != nil {
			code, msg = "RESTORE_CANCELED", "the restore was canceled; the target may be partially restored"
			e.servers.MarkRestoreIncomplete(context.Background(), req.TargetServerID)
			finish(RestoreCanceled, code, msg, nil)
			return
		}
		e.servers.MarkRestoreIncomplete(context.Background(), req.TargetServerID)
		finish(RestoreFailed, code, msg, nil)
		return
	}
	e.restoreEvent(id, "info", "applied", map[string]any{"written": result.Written, "skipped": result.Skipped, "deleted": result.Deleted,
		"failed": result.Failed}, "Restore applied")
	status, code, msg := RestoreCompleted, "", ""
	if result.Failed > 0 || result.VerifyFailures > 0 {
		status, code, msg = RestoreFailed, "RESTORE_INCOMPLETE", fmt.Sprintf("%d entries failed, %d verification failures", result.Failed, result.VerifyFailures)
		e.servers.MarkRestoreIncomplete(context.Background(), req.TargetServerID)
	}
	if kind == "test" && status == RestoreCompleted {
		e.store.db.Exec(`UPDATE backup_jobs SET last_test_restore_at = ? WHERE id = ?`, dbtime.Now(), j.ID)
	}
	finish(status, code, msg, result)
}

func (e *Engine) serverRuns(serverID string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, ar := range e.running {
		if ar.serverID == serverID {
			n++
		}
	}
	return n
}

// CancelRestore requests cancellation.
func (e *Engine) CancelRestore(id string) error {
	e.restores.mu.Lock()
	defer e.restores.mu.Unlock()
	c := e.restores.cancels[id]
	if c == nil {
		return &RunError{Code: "RESTORE_FINISHED", Message: "the restore is not running"}
	}
	c()
	return nil
}

const restoreCols = `r.id, r.kind, r.restore_point_id, r.job_id, j.name, r.target_server_id, s.name, r.status, r.phase, r.options_json,
	r.preview_json, r.result_json, r.error_code, r.message, r.safety_run_id, r.created_by, r.created_at, r.started_at, r.finished_at`

const restoreFrom = ` FROM restores r JOIN backup_jobs j ON j.id = r.job_id JOIN servers s ON s.id = r.target_server_id`

func scanRestore(row interface{ Scan(...any) error }) (*Restore, error) {
	var r Restore
	var opts, pv, res, created string
	var started, finished sql.NullString
	if err := row.Scan(&r.ID, &r.Kind, &r.RestorePointID, &r.JobID, &r.JobName, &r.TargetServerID, &r.TargetName, &r.Status, &r.Phase,
		&opts, &pv, &res, &r.ErrorCode, &r.Message, &r.SafetyRunID, &r.CreatedBy, &created, &started, &finished); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.Options, r.Preview, r.Result = json.RawMessage(opts), json.RawMessage(pv), json.RawMessage(res)
	r.CreatedAt, r.StartedAt, r.FinishedAt = dbtime.Parse(created), dbtime.ParseNull(started), dbtime.ParseNull(finished)
	return &r, nil
}

// GetRestore returns a restore with its events.
func (e *Engine) GetRestore(ctx context.Context, id string) (*Restore, error) {
	r, err := scanRestore(e.store.db.QueryRowContext(ctx, `SELECT `+restoreCols+restoreFrom+` WHERE r.id = ?`, id))
	if err != nil {
		return nil, err
	}
	rows, err := e.store.db.QueryContext(ctx, `SELECT created_at, level, code, params_json, message FROM restore_events WHERE restore_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	r.Events = []Event{}
	for rows.Next() {
		var ev Event
		var at, params string
		rows.Scan(&at, &ev.Level, &ev.Code, &params, &ev.Message)
		ev.At = dbtime.Parse(at)
		json.Unmarshal([]byte(params), &ev.Params)
		r.Events = append(r.Events, ev)
	}
	return r, rows.Err()
}

// ListRestores returns recent restores (optionally of one job).
func (e *Engine) ListRestores(ctx context.Context, jobID string) ([]*Restore, error) {
	q := `SELECT ` + restoreCols + restoreFrom
	var args []any
	if jobID != "" {
		q += ` WHERE r.job_id = ?`
		args = append(args, jobID)
	}
	rows, err := e.store.db.QueryContext(ctx, q+` ORDER BY r.created_at DESC LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Restore{}
	for rows.Next() {
		r, err := scanRestore(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecoverRestores marks restores interrupted by a restart.
func (e *Engine) recoverRestores(ctx context.Context) {
	e.store.db.ExecContext(ctx, `UPDATE restores SET status = ?, error_code = 'INTERRUPTED', message = 'the application was restarted during the restore',
		finished_at = ? WHERE status IN (?, ?)`, RestoreFailed, dbtime.Now(), RestoreQueued, RestoreRunning)
}

// TestRestore restores a point below the test root, verifies all hashes and
// removes the data again.
func (e *Engine) TestRestore(ctx context.Context, a audit.Actor, jobID, rpID string) (*Restore, error) {
	j, err := e.jobs.Get(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if rpID == "" {
		rps, err := e.store.RestorePoints(ctx, jobID)
		if err != nil || len(rps) == 0 {
			return nil, &RunError{Code: "NO_RESTORE_POINT", Message: "the job has no restore point"}
		}
		rpID = rps[0].ID
	}
	req := RestoreRequest{RestorePointID: rpID, Scope: "job", TargetServerID: j.ServerID, PathMode: "alternate",
		AlternateRoot: remote.TestRestoreRoot + "/" + j.ID, Conflict: "overwrite", Verify: "full", Confirm: true, cleanupAfter: true}
	return e.startTest(ctx, a, req)
}

func (e *Engine) startTest(ctx context.Context, a audit.Actor, req RestoreRequest) (*Restore, error) {
	return e.StartRestore(ctx, a, req, "test")
}

// ---- Exports ----

// Export is an export record.
type Export struct {
	ID             string    `json:"id"`
	RestorePointID string    `json:"restore_point_id"`
	JobID          string    `json:"job_id"`
	JobName        string    `json:"job_name"`
	Format         string    `json:"format"`
	Paths          []string  `json:"paths"`
	Status         string    `json:"status"`
	SizeBytes      int64     `json:"size_bytes"`
	SHA256         string    `json:"sha256"`
	Files          int64     `json:"files"`
	Message        string    `json:"message"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
	// ExpiresAt follows the current retention setting; nil keeps the
	// export permanently.
	ExpiresAt   *time.Time `json:"expires_at"`
	RPCreatedAt time.Time  `json:"restore_point_created_at"`
}

// CreateExport builds a complete archive in the background.
func (e *Engine) CreateExport(ctx context.Context, a audit.Actor, rpID, format string, paths []string) (*Export, error) {
	if _, ok := repo.ExportFormats[format]; !ok {
		return nil, jobs.FieldErrors{"format": "must be tar.zst, tar.gz or zip"}
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
			return nil, jobs.FieldErrors{"paths": "paths must be absolute"}
		}
	}
	rp, err := e.store.GetRestorePoint(ctx, rpID)
	if err != nil || rp.Status == "deleted" {
		return nil, ErrNotFound
	}
	id := ids.New()
	// expires_at only documents the value at creation; the effective
	// expiry is derived from the current retention setting.
	ttl := e.exportTTL()
	pathsRaw, _ := json.Marshal(orEmptyStrings(paths))
	if _, err := e.store.db.ExecContext(ctx, `INSERT INTO exports (id, restore_point_id, job_id, format, paths_json, status, created_by, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?)`, id, rp.ID, rp.JobID, format, string(pathsRaw), a.Username, dbtime.Now(),
		dbtime.Format(time.Now().Add(max(ttl, 0)))); err != nil {
		return nil, err
	}
	e.audit.Record(ctx, audit.Event{Actor: a, Action: "export.created", Category: audit.CategoryRestore, EntityType: "export", EntityID: id,
		Success: true, Metadata: map[string]any{"restore_point_id": rp.ID, "format": format, "paths": len(paths)}})
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.buildExport(id, rp, format, paths)
	}()
	return e.GetExport(ctx, id)
}

func orEmptyStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (e *Engine) buildExport(id string, rp *RestorePoint, format string, paths []string) {
	ctx := context.Background()
	dst := e.repo.ExportPath(rp.JobID, id, format)
	os.MkdirAll(path.Dir(dst), 0o700)
	fail := func(msg string) {
		os.Remove(dst)
		e.store.db.Exec(`UPDATE exports SET status = 'failed', message = ? WHERE id = ?`, truncate(msg, 500), id)
	}
	f, err := os.OpenFile(dst+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		fail(err.Error())
		return
	}
	h := sha256.New()
	info := map[string]any{"format_version": 1, "job_id": rp.JobID, "job_name": rp.JobName, "server": rp.ServerName,
		"restore_point_id": rp.ID, "created_at": rp.CreatedAt, "exported_at": time.Now().UTC(), "selection": orEmptyStrings(paths)}
	st, err := e.repo.Export(ctx, rp.JobID, rp.ID, paths, format, info, io.MultiWriter(f, h))
	if err == nil {
		err = f.Sync()
	}
	f.Close()
	if err == nil {
		err = os.Rename(dst+".tmp", dst)
	}
	if err != nil {
		os.Remove(dst + ".tmp")
		fail(err.Error())
		return
	}
	fi, _ := os.Stat(dst)
	e.store.db.Exec(`UPDATE exports SET status = 'ready', size_bytes = ?, sha256 = ?, files = ? WHERE id = ?`, fi.Size(),
		hex.EncodeToString(h.Sum(nil)), st.Files, id)
}

const exportCols = `x.id, x.restore_point_id, x.job_id, j.name, x.format, x.paths_json, x.status, x.size_bytes, x.sha256, x.files, x.message,
	x.created_by, x.created_at, x.expires_at, COALESCE(rp.created_at, '')`

const exportFrom = ` FROM exports x JOIN backup_jobs j ON j.id = x.job_id LEFT JOIN restore_points rp ON rp.id = x.restore_point_id`

// exportTTL is the lifetime of exports; 0 keeps them permanently.
func (e *Engine) exportTTL() time.Duration {
	return time.Duration(e.settings.Get().Retention.ExportHours) * time.Hour
}

// withExpiry sets the effective expiry of an export.
func (e *Engine) withExpiry(x *Export) *Export {
	x.ExpiresAt = nil
	if ttl := e.exportTTL(); ttl > 0 {
		at := x.CreatedAt.Add(ttl)
		x.ExpiresAt = &at
	}
	return x
}

func scanExport(row interface{ Scan(...any) error }) (*Export, error) {
	var x Export
	var paths, created, expires, rpCreated string
	if err := row.Scan(&x.ID, &x.RestorePointID, &x.JobID, &x.JobName, &x.Format, &paths, &x.Status, &x.SizeBytes, &x.SHA256, &x.Files,
		&x.Message, &x.CreatedBy, &created, &expires, &rpCreated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	json.Unmarshal([]byte(paths), &x.Paths)
	x.CreatedAt, x.RPCreatedAt = dbtime.Parse(created), dbtime.Parse(rpCreated)
	return &x, nil
}

// GetExport returns one export.
func (e *Engine) GetExport(ctx context.Context, id string) (*Export, error) {
	x, err := scanExport(e.store.db.QueryRowContext(ctx, `SELECT `+exportCols+exportFrom+` WHERE x.id = ?`, id))
	if err != nil {
		return nil, err
	}
	return e.withExpiry(x), nil
}

// ListExports returns exports that are not expired.
func (e *Engine) ListExports(ctx context.Context) ([]*Export, error) {
	rows, err := e.store.db.QueryContext(ctx, `SELECT `+exportCols+exportFrom+` WHERE x.status <> 'expired' ORDER BY x.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Export{}
	for rows.Next() {
		x, err := scanExport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e.withExpiry(x))
	}
	return out, rows.Err()
}

// ExportFile returns the path of a ready export.
func (e *Engine) ExportFile(x *Export) string { return e.repo.ExportPath(x.JobID, x.ID, x.Format) }

// DeleteExport removes an export file.
func (e *Engine) DeleteExport(ctx context.Context, id string) error {
	x, err := e.GetExport(ctx, id)
	if err != nil {
		return err
	}
	os.Remove(e.ExportFile(x))
	_, err = e.store.db.ExecContext(ctx, `UPDATE exports SET status = 'expired' WHERE id = ?`, id)
	return err
}

// cleanupExports deletes exports whose lifetime has passed.
func (e *Engine) cleanupExports(ctx context.Context, now time.Time) {
	if e.exportTTL() <= 0 {
		return
	}
	rows, err := e.store.db.QueryContext(ctx, `SELECT `+exportCols+exportFrom+` WHERE x.status IN ('ready', 'failed')`)
	if err != nil {
		return
	}
	var list []*Export
	for rows.Next() {
		if x, err := scanExport(rows); err == nil && !e.withExpiry(x).ExpiresAt.After(now) {
			list = append(list, x)
		}
	}
	rows.Close()
	for _, x := range list {
		e.DeleteExport(ctx, x.ID)
	}
}
