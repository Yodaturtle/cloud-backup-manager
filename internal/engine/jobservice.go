package engine

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/servers"
)

// Errors of the job service.
var (
	ErrServerNotReady = &RunError{Code: CodeServerNotReady, Message: "the server is not ready for backups; install the remote helper first"}
	ErrJobActive      = &RunError{Code: CodeAlreadyActive, Message: "the job has an active run"}
)

// SaveResult is returned when a job is created or updated.
type SaveResult struct {
	Job      *jobs.Job      `json:"job"`
	Warnings []jobs.Warning `json:"warnings"`
}

// ValidateJob checks input without saving (wizard review step).
func (e *Engine) ValidateJob(ctx context.Context, in *jobs.Input) (jobs.FieldErrors, []jobs.Warning, error) {
	f, w := in.Validate()
	if in.ServerID == "" {
		f["server_id"] = "required"
	} else if srv, err := e.servers.Store().Get(ctx, in.ServerID); err != nil {
		f["server_id"] = "unknown server"
	} else if srv.SetupState != servers.SetupReady {
		f["server_id"] = "the server is not ready for backups"
	} else if (jobs.NeedsSchema2(in.Consistency, in.Artifacts, in.Priority) || len(in.FollowStacks) > 0) && srv.HelperStatus != servers.HelperCurrent {
		// These features need a helper that understands plan schema 2.
		f["server_id"] = "update the remote helper of this server first"
	}
	return f, jobs.SortWarnings(w), nil
}

// SaveJob creates or updates a job and installs the new plan revision on
// the server within the acting user's privileged session.
// The local record is only written after the remote installation
// succeeded, so both sides always agree on the plan hash.
func (e *Engine) SaveJob(ctx context.Context, a audit.Actor, id string, in jobs.Input) (*SaveResult, error) {
	f, warnings, _ := e.ValidateJob(ctx, &in)
	var existing *jobs.Job
	if id != "" {
		j, err := e.jobs.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		existing = j
		if in.ServerID != j.ServerID {
			f["server_id"] = "the server of a job cannot be changed"
		}
		if active, _ := e.store.Active(ctx, id); active {
			return nil, ErrJobActive
		}
	}
	if len(f) > 0 {
		return nil, f
	}
	if e.ServerLocked(in.ServerID) {
		return nil, ErrMaintenance
	}
	j := &jobs.Job{ID: id, ServerID: in.ServerID, Name: in.Name, Description: in.Description, Enabled: in.Enabled,
		Schedule: in.Schedule, Timezone: in.Timezone, Retention: in.Retention, Hashing: in.Hashing, Compression: in.Compression,
		BandwidthBps: in.BandwidthBps, SLAHours: in.SLAHours, Consistency: in.Consistency, Artifacts: in.Artifacts, Priority: in.Priority,
		Sources: in.Sources, FollowStacks: in.FollowStacks, PlanRevision: 1}
	if existing == nil {
		j.ID = ids.New()
	} else {
		j.PlanRevision = existing.PlanRevision + 1
	}
	_, raw, hash, err := jobs.BuildPlan(j)
	if err != nil {
		return nil, jobs.FieldErrors{"sources": err.Error()}
	}
	recipient, err := e.transportRecipient(ctx)
	if err != nil {
		return nil, err
	}
	def, err := jobs.Definition(j, raw, hash, j.PlanRevision, recipient)
	if err != nil {
		return nil, err
	}
	if err := e.servers.InstallJob(ctx, a, j.ServerID, def); err != nil {
		e.audit.Record(ctx, audit.Event{Actor: a, Action: "job.plan_installed", Category: audit.CategoryConfiguration,
			EntityType: "job", EntityID: j.ID, Success: false, Metadata: map[string]any{"reason": err.Error()}})
		return nil, err
	}
	j.RemotePlanHash, j.RemoteState = hash, "installed"
	// New jobs are encrypted at rest by default.
	if existing == nil && e.keys != nil && e.settings.Get().Storage.RepositoryEncryptionDefault {
		if _, err := e.keys.Create(ctx, j.ID); err != nil {
			return nil, err
		}
	}
	j.NextRunAt = nextRun(j, time.Now())
	if err := e.jobs.Save(ctx, j, existing == nil); err != nil {
		return nil, err
	}
	action := "job.created"
	if existing != nil {
		action = "job.updated"
	}
	e.audit.Record(ctx, audit.Event{Actor: a, Action: action, Category: audit.CategoryConfiguration, EntityType: "job", EntityID: j.ID,
		Success: true, Metadata: map[string]any{"name": j.Name, "server_id": j.ServerID, "plan_revision": j.PlanRevision,
			"plan_hash": hash, "sources": len(j.Sources)}})
	e.RefreshHealth(ctx, j.ID)
	saved, err := e.jobs.Get(ctx, j.ID)
	if err != nil {
		return nil, err
	}
	return &SaveResult{Job: saved, Warnings: warnings}, nil
}

// transportRecipient returns the public transport key pinned in job definitions.
func (e *Engine) transportRecipient(ctx context.Context) (string, error) {
	if e.transport == nil {
		return "", &RunError{Code: CodeTransportKeyMissing, Message: "the transport identity is not configured"}
	}
	r, err := e.transport.Recipient(ctx)
	if err != nil {
		return "", &RunError{Code: CodeTransportKeyMissing, Message: err.Error()}
	}
	return r, nil
}

// ReinstallPlans installs the current plan of every job of a server again
// (after a helper installation or update), so the root-owned definitions
// carry the transport recipient this build requires. It runs within the
// acting user's privileged session and returns the number of reinstalled
// plans and the names of jobs that could not be updated.
func (e *Engine) ReinstallPlans(ctx context.Context, a audit.Actor, serverID string) (int, []string, error) {
	recipient, err := e.transportRecipient(ctx)
	if err != nil {
		return 0, nil, err
	}
	list, err := e.jobs.List(ctx, serverID)
	if err != nil {
		return 0, nil, err
	}
	n := 0
	var failed []string
	for _, item := range list {
		j, err := e.jobs.Get(ctx, item.ID)
		if err != nil {
			failed = append(failed, item.Name+": "+err.Error())
			continue
		}
		if active, _ := e.store.Active(ctx, j.ID); active {
			failed = append(failed, j.Name+": a run is active")
			continue
		}
		_, raw, hash, err := jobs.BuildPlan(j)
		if err != nil {
			failed = append(failed, j.Name+": "+err.Error())
			continue
		}
		def, err := jobs.Definition(j, raw, hash, j.PlanRevision, recipient)
		if err != nil {
			failed = append(failed, j.Name+": "+err.Error())
			continue
		}
		if err := e.servers.InstallJob(ctx, a, serverID, def); err != nil {
			failed = append(failed, j.Name+": "+err.Error())
			continue
		}
		if err := e.jobs.SetRemotePlan(ctx, j.ID, hash); err != nil {
			failed = append(failed, j.Name+": "+err.Error())
			continue
		}
		n++
	}
	e.audit.Record(ctx, audit.Event{Actor: a, Action: "job.plans_reinstalled", Category: audit.CategoryConfiguration,
		EntityType: "server", EntityID: serverID, Success: len(failed) == 0, Metadata: map[string]any{"reinstalled": n, "failed": failed}})
	return n, failed, nil
}

// SetEnabled enables or disables a job. The remote plan stays.
func (e *Engine) SetEnabled(ctx context.Context, a audit.Actor, id string, enabled bool) (*jobs.Job, error) {
	j, err := e.jobs.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	j.Enabled = enabled
	if err := e.jobs.SetEnabled(ctx, id, enabled, nextRun(j, time.Now())); err != nil {
		return nil, err
	}
	e.RefreshHealth(ctx, id)
	e.audit.Record(ctx, audit.Event{Actor: a, Action: "job.enabled_changed", Category: audit.CategoryConfiguration, EntityType: "job",
		EntityID: id, Success: true, Metadata: map[string]any{"enabled": enabled}})
	return e.jobs.Get(ctx, id)
}

// DeleteJob removes a job; optionally its remote definition (privileged
// session required) and its repository data.
func (e *Engine) DeleteJob(ctx context.Context, a audit.Actor, id string, removeRemote, removeData bool) error {
	j, err := e.jobs.Get(ctx, id)
	if err != nil {
		return err
	}
	if active, _ := e.store.Active(ctx, id); active {
		return ErrJobActive
	}
	if removeRemote {
		if err := e.servers.RemoveJob(ctx, a, j.ServerID, j.ID); err != nil {
			return err
		}
	}
	if err := e.jobs.Delete(ctx, id); err != nil {
		return err
	}
	if removeData {
		if err := e.repo.DeleteJob(id); err != nil {
			return err
		}
		if e.keys != nil {
			e.keys.Delete(ctx, id)
		}
	}
	e.audit.Record(ctx, audit.Event{Actor: a, Action: "job.deleted", Category: audit.CategoryConfiguration, EntityType: "job",
		EntityID: id, Success: true, Metadata: map[string]any{"name": j.Name, "remote_removed": removeRemote, "data_removed": removeData}})
	return nil
}

// JobUsage returns the physical repository size of a job.
func (e *Engine) JobUsage(id string) int64 { return e.repo.Usage(id) }

// ErrIsJobNotFound reports whether err means an unknown job.
func ErrIsJobNotFound(err error) bool { return errors.Is(err, jobs.ErrNotFound) }

// DeleteRestorePoint removes a restore point manually. Pinned
// points must be unpinned first; the job must not be running because GC
// follows.
func (e *Engine) DeleteRestorePoint(ctx context.Context, a audit.Actor, id string) error {
	rp, err := e.store.GetRestorePoint(ctx, id)
	if err != nil {
		return err
	}
	if rp.Status == "deleted" {
		return ErrNotFound
	}
	if rp.Pinned {
		return &RunError{Code: "RESTORE_POINT_PINNED", Message: "unpin the restore point before deleting it"}
	}
	if active, _ := e.store.Active(ctx, rp.JobID); active {
		return ErrJobActive
	}
	if err := e.store.MarkRestorePointDeleted(ctx, id); err != nil {
		return err
	}
	e.repo.DeleteRestorePoint(rp.JobID, id)
	keep, err := e.store.RestorePointIDs(ctx, rp.JobID, "available")
	if err != nil {
		return err
	}
	corrupt, err := e.store.RestorePointIDs(ctx, rp.JobID, "corrupt")
	if err != nil {
		return err
	}
	gc, gcErr := e.repo.GarbageCollect(ctx, rp.JobID, append(keep, corrupt...))
	if err := e.RefreshChain(ctx, rp.JobID); err != nil {
		e.log.Warn("restore point sizes could not be updated", "job", rp.JobID, "error", err)
	}
	meta := map[string]any{"job_id": rp.JobID, "created_at": rp.CreatedAt}
	if gc != nil {
		meta["removed_objects"], meta["removed_bytes"] = gc.Removed, gc.RemovedBytes
	}
	e.audit.Record(ctx, audit.Event{Actor: a, Action: "restore_point.deleted", Category: audit.CategoryBackup, EntityType: "restore_point",
		EntityID: id, Success: true, Metadata: meta})
	e.RefreshHealth(ctx, rp.JobID)
	return gcErr
}

// PreviewJob runs a preview scan for unsaved job input.
func (e *Engine) PreviewJob(ctx context.Context, a audit.Actor, in jobs.Input) (*remote.PreviewScan, error) {
	f, _, _ := e.ValidateJob(ctx, &in)
	if len(f) > 0 {
		return nil, f
	}
	j := &jobs.Job{ID: ids.New(), Name: in.Name, Hashing: in.Hashing, Compression: in.Compression, Sources: in.Sources}
	p, _, _, err := jobs.BuildPlan(j)
	if err != nil {
		return nil, jobs.FieldErrors{"sources": err.Error()}
	}
	raw, _ := json.Marshal(p)
	return e.servers.PreviewScan(ctx, a, in.ServerID, raw)
}
