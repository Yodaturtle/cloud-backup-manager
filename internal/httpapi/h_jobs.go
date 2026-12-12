package httpapi

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"cloudbackupmanager/internal/docker"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/users"
)

// writeJobError maps engine and job errors to API responses.
func (a *API) writeJobError(w http.ResponseWriter, r *http.Request, err error) {
	var fe jobs.FieldErrors
	var re *engine.RunError
	var he *remote.Error
	switch {
	case errors.As(err, &fe):
		writeFieldErrors(w, fe)
	case errors.Is(err, jobs.ErrNotFound), errors.Is(err, engine.ErrNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Not found.")
	case errors.As(err, &re):
		writeError(w, http.StatusConflict, re.Code, re.Message)
	case errors.As(err, &he):
		status := http.StatusBadGateway
		if he.Code == remote.CodeInvalidJob || he.Code == remote.CodeUsage {
			status = http.StatusUnprocessableEntity
		}
		writeError(w, status, he.Code, he.Message)
	default:
		a.writeServerError(w, r, err)
	}
}

// jobView adds repository usage for the detail page.
type jobView struct {
	*jobs.Job
	RepositoryBytes int64                `json:"repository_bytes"`
	ChangeRate      *float64             `json:"change_rate"`
	EffectiveSLA    int                  `json:"effective_sla_hours"`
	Drift           []docker.Drift       `json:"docker_drift"`
	MissingSources  []string             `json:"missing_sources"`
	Encryption      engine.JobEncryption `json:"encryption"`
	// Size terms of the job page.
	LatestLogicalBytes int64 `json:"latest_logical_bytes"` // data of the newest restore point
	VirtualBytes       int64 `json:"virtual_bytes"`        // sum over all restore points as full states
	StoredBytes        int64 `json:"stored_bytes"`         // sum of the points' stored sizes
	// MissedAt is the first scheduled execution without a backup.
	MissedAt *time.Time `json:"missed_at,omitempty"`
	// SourceEntries tells for sources without a known entry type whether
	// they are files or directories (from the newest restore point).
	SourceEntries map[string]string `json:"source_entries"`
}

// redact hides commands of sensitive hooks from non-administrators.
func redact(r *http.Request, j *jobs.Job) {
	if currentUser(r).Role != users.RoleAdministrator {
		for i := range j.Artifacts {
			if j.Artifacts[i].Sensitive {
				j.Artifacts[i].Command, j.Artifacts[i].CleanupCommand = "••••••", "••••••"
			}
		}
	}
	if j.Consistency.Sensitive && currentUser(r).Role != users.RoleAdministrator {
		if j.Consistency.PreCommand != "" {
			j.Consistency.PreCommand = "••••••"
		}
		if j.Consistency.PostCommand != "" {
			j.Consistency.PostCommand = "••••••"
		}
	}
}

func (a *API) jobList(w http.ResponseWriter, r *http.Request) {
	list, err := a.jobs.List(r.Context(), r.URL.Query().Get("server_id"))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	out := []*jobs.Job{}
	for _, j := range list {
		redact(r, j)
		a.attachJobProgress(j)
		if q == "" || strings.Contains(strings.ToLower(j.Name+" "+j.ServerName+" "+j.Description), q) {
			out = append(out, j)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (a *API) jobGet(w http.ResponseWriter, r *http.Request) {
	j, err := a.jobs.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	redact(r, j)
	a.attachJobProgress(j)
	view := jobView{Job: j, EffectiveSLA: jobs.EffectiveSLA(j), Drift: []docker.Drift{},
		Encryption: a.engine.Encryption(r.Context(), j.ID)}
	if scan, _, err := a.docker.Get(r.Context(), j.ServerID); err == nil {
		if d := docker.DetectDrift(j, scan); d != nil {
			// Parts of followed stacks are reported until a successful run
			// has backed them up once.
			known := a.engine.Store().LastStackParts(r.Context(), j.ID)
			for _, x := range d {
				if x.Code == "stack_part_new" && known[docker.StackPartName(x)] {
					continue
				}
				view.Drift = append(view.Drift, x)
			}
		}
	}
	view.MissingSources = []string{}
	for p := range a.engine.Store().LastMissingSources(r.Context(), j.ID) {
		view.MissingSources = append(view.MissingSources, p)
	}
	sort.Strings(view.MissingSources)
	view.SourceEntries = map[string]string{}
	if rps, err := a.engine.Store().RestorePoints(r.Context(), j.ID); err == nil && len(rps) > 0 {
		view.LatestLogicalBytes = rps[0].LogicalBytes
		for _, rp := range rps {
			view.VirtualBytes += rp.LogicalBytes
			if rp.StoredBytes != nil {
				view.StoredBytes += *rp.StoredBytes
			}
		}
		// Repository usage from the measured chain sizes (no directory walk
		// on every page load, which took long for large jobs).
		view.RepositoryBytes = view.StoredBytes
		var unknown []string
		for _, s := range j.Sources {
			if s.Entry == "" {
				unknown = append(unknown, s.Path)
			}
		}
		if len(unknown) > 0 {
			view.SourceEntries = a.engine.Repo().EntryTypes(r.Context(), j.ID, rps[0].ID, unknown)
		}
		if j.Enabled {
			if at, n := jobs.Missed(j, rps[0].CreatedAt, time.Now()); n > 0 {
				view.MissedAt = &at
			}
		}
	} else if j.Enabled {
		if at, n := jobs.Missed(j, j.CreatedAt, time.Now()); n > 0 {
			view.MissedAt = &at
		}
	}
	// Average change rate: changed bytes relative to the
	// logical size, over the last completed runs.
	if runs, err := a.engine.Store().List(r.Context(), j.ID, 30); err == nil {
		var sum float64
		n := 0
		for _, run := range runs {
			if run.Status == engine.StatusCompleted && run.TransferType == "incremental" && run.LogicalBytes > 0 {
				sum += float64(run.ChangedBytes) / float64(run.LogicalBytes)
				n++
			}
		}
		if n > 0 {
			avg := sum / float64(n) * 100
			view.ChangeRate = &avg
		}
	}
	writeJSON(w, http.StatusOK, view)
}

func (a *API) jobValidate(w http.ResponseWriter, r *http.Request) {
	var in jobs.Input
	if !decode(w, r, &in) {
		return
	}
	f, warnings, err := a.engine.ValidateJob(r.Context(), &in)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": len(f) == 0, "fields": f, "warnings": orEmpty(warnings), "normalized": in})
}

func (a *API) jobCreate(w http.ResponseWriter, r *http.Request) { a.jobSave(w, r, "") }
func (a *API) jobUpdate(w http.ResponseWriter, r *http.Request) { a.jobSave(w, r, r.PathValue("id")) }

// jobSave creates or updates a job. The plan is installed remotely within
// the privileged session of the acting administrator.
func (a *API) jobSave(w http.ResponseWriter, r *http.Request, id string) {
	var in jobs.Input
	if !decode(w, r, &in) {
		return
	}
	ctx, cancel := remoteCtx(r)
	defer cancel()
	res, err := a.engine.SaveJob(ctx, actor(r), id, in)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	status := http.StatusOK
	if id == "" {
		status = http.StatusCreated
	}
	res.Warnings = orEmpty(res.Warnings)
	writeJSON(w, status, res)
}

func (a *API) jobSchedulePreview(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Schedule jobs.Schedule `json:"schedule"`
		Timezone string        `json:"timezone"`
	}
	if !decode(w, r, &body) {
		return
	}
	in := jobs.Input{Name: "x", Retention: 1, Schedule: body.Schedule, Timezone: body.Timezone, Sources: []jobs.Source{{Path: "/"}}}
	if f, _ := in.Validate(); f["schedule"] != "" || f["timezone"] != "" {
		writeFieldErrors(w, map[string]string{"schedule": f["schedule"], "timezone": f["timezone"]})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"next": orEmpty(engine.PreviewSchedule(in.Schedule, in.Timezone, 5))})
}

func (a *API) jobEnable(w http.ResponseWriter, r *http.Request)  { a.jobSetEnabled(w, r, true) }
func (a *API) jobDisable(w http.ResponseWriter, r *http.Request) { a.jobSetEnabled(w, r, false) }

func (a *API) jobSetEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	j, err := a.engine.SetEnabled(r.Context(), actor(r), r.PathValue("id"), enabled)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, j)
}

// jobDelete: ?remote=true removes the remote plan (privileged session),
// ?data=true deletes all restore points and repository data.
func (a *API) jobDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	q := r.URL.Query()
	ctx, cancel := remoteCtx(r)
	defer cancel()
	if err := a.engine.DeleteJob(ctx, actor(r), r.PathValue("id"), q.Get("remote") == "true", q.Get("data") == "true"); err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) jobRunNow(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Note         string `json:"note"`
		Pin          bool   `json:"pin"`
		FullBaseline string `json:"full_baseline"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.FullBaseline != "" && currentUser(r).Role != users.RoleAdministrator {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "Only administrators can request a full baseline.")
		return
	}
	if len(body.Note) > 500 {
		writeFieldErrors(w, map[string]string{"note": "at most 500 characters"})
		return
	}
	// Pinning affects retention and is reserved for administrators.
	if body.Pin && currentUser(r).Role != users.RoleAdministrator {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "Only administrators can pin restore points.")
		return
	}
	run, err := a.engine.EnqueueBaseline(r.Context(), r.PathValue("id"), "manual", currentUser(r).Username, strings.TrimSpace(body.Note), body.Pin,
		body.FullBaseline)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, run)
}

func (a *API) jobRuns(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := a.engine.Store().List(r.Context(), r.PathValue("id"), limit)
	a.engine.AttachProgress(runs...)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": runs})
}

func (a *API) jobRestorePoints(w http.ResponseWriter, r *http.Request) {
	rps, err := a.engine.Store().RestorePoints(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rps})
}

func (a *API) runList(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := a.engine.Store().List(r.Context(), "", limit)
	a.engine.AttachProgress(runs...)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": runs})
}

func (a *API) runGet(w http.ResponseWriter, r *http.Request) {
	run, err := a.engine.Store().Get(r.Context(), r.PathValue("id"))
	a.engine.AttachProgress(run)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (a *API) runCancel(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	if err := a.engine.Cancel(r.Context(), r.PathValue("id")); err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

func (a *API) restorePointUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Pinned bool   `json:"pinned"`
		Note   string `json:"note"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Note) > 500 {
		writeFieldErrors(w, map[string]string{"note": "at most 500 characters"})
		return
	}
	if err := a.engine.Store().UpdateRestorePoint(r.Context(), r.PathValue("id"), body.Pinned, strings.TrimSpace(body.Note)); err != nil {
		a.writeJobError(w, r, err)
		return
	}
	rp, err := a.engine.Store().GetRestorePoint(r.Context(), r.PathValue("id"))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rp)
}

// serverFilesystem lists a remote directory for the source picker.
func (a *API) serverFilesystem(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	if p == "" {
		p = "/"
	}
	ctx, cancel := remoteCtx(r)
	defer cancel()
	listing, err := a.servers.ListDir(ctx, actor(r), r.PathValue("id"), p)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, listing)
}

// jobPreviewScan estimates files and size of unsaved job input.
func (a *API) jobPreviewScan(w http.ResponseWriter, r *http.Request) {
	var in jobs.Input
	if !decode(w, r, &in) {
		return
	}
	ctx, cancel := remoteCtx(r)
	defer cancel()
	pv, err := a.engine.PreviewJob(ctx, actor(r), in)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pv)
}

// attachJobProgress adds the progress of the job's running backup.
func (a *API) attachJobProgress(j *jobs.Job) {
	if j.ActiveRunID != "" {
		if p := a.engine.ActiveProgress(j.ActiveRunID); p != nil {
			j.ActiveProgress = p
		}
	}
}
