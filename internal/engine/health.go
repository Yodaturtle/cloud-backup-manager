package engine

import (
	"context"
	"time"

	"cloudbackupmanager/internal/docker"
	"cloudbackupmanager/internal/jobs"
)

// Health reasons (codes translated by the UI).
const (
	ReasonOK                  = ""
	ReasonDisabled            = "disabled"
	ReasonLastRunFailed       = "last_run_failed"
	ReasonCorrupt             = "restore_point_corrupt"
	ReasonSLAExceeded         = "sla_exceeded" // several scheduled backups missed
	ReasonRunMissed           = "run_missed"   // one scheduled backup missed
	ReasonNeverSuccessful     = "never_successful"
	ReasonVerificationOverdue = "verification_overdue"
	ReasonDockerDrift         = "docker_drift"
	ReasonRestoreTestOverdue  = "restore_test_overdue"
)

// Health evaluates a job. It is pure so it can be tested.
func Health(j *jobs.Job, lastRun *Run, newest *time.Time, corrupt, drift bool, lastVerified *time.Time, verifyDays, restoreTestDays int, now time.Time) (string, string) {
	if !j.Enabled {
		return "unknown", ReasonDisabled
	}
	if lastRun != nil && (lastRun.Status == StatusFailed || lastRun.Status == StatusInterrupted) {
		return "error", ReasonLastRunFailed
	}
	if corrupt {
		return "error", ReasonCorrupt
	}
	// Missed backups follow the schedule: a job is only reported
	// when a scheduled execution plus the grace period has passed without a
	// new restore point, never merely because time passed between two
	// planned runs.
	since := j.CreatedAt
	if newest != nil {
		since = *newest
	}
	switch _, missed := jobs.Missed(j, since, now); {
	case missed >= 2:
		return "error", ReasonSLAExceeded
	case missed == 1:
		return "warning", ReasonRunMissed
	}
	if newest == nil {
		// Nothing expected yet: not a problem, just not run yet.
		return "unknown", ReasonNeverSuccessful
	}
	if drift {
		return "warning", ReasonDockerDrift
	}
	// Restore test SLA, only once the job could have been tested.
	if restoreTestDays > 0 && now.Sub(j.CreatedAt) > time.Duration(restoreTestDays)*24*time.Hour {
		if j.LastTestRestoreAt == nil || now.Sub(*j.LastTestRestoreAt) > time.Duration(restoreTestDays)*24*time.Hour {
			return "warning", ReasonRestoreTestOverdue
		}
	}
	if VerificationDue(j.CreatedAt, lastVerified, verifyDays, 7*24*time.Hour, now) {
		return "warning", ReasonVerificationOverdue
	}
	return "healthy", ReasonOK
}

// RefreshHealth recomputes and stores the health of a job.
func (e *Engine) RefreshHealth(ctx context.Context, jobID string) {
	j, err := e.jobs.Get(ctx, jobID)
	if err != nil {
		return
	}
	last, err := e.store.LastFinishedRun(ctx, jobID)
	if err != nil {
		last = nil
	}
	var newest *time.Time
	if rps, err := e.store.RestorePoints(ctx, jobID); err == nil && len(rps) > 0 {
		newest = &rps[0].CreatedAt
	}
	corrupt, _ := e.store.RestorePointIDs(ctx, jobID, "corrupt")
	drift := false
	if e.docker != nil {
		if scan, _, err := e.docker.Get(ctx, j.ServerID); err == nil {
			drift = len(docker.Warnings(docker.DetectDrift(j, scan))) > 0
		}
	}
	st := e.settings.Get().Storage
	health, reason := Health(j, last, newest, len(corrupt) > 0, drift, e.store.LatestVerifiedAt(ctx, jobID),
		st.VerifyIntervalDays, st.RestoreTestDays, time.Now())
	e.jobs.SetHealth(ctx, jobID, health, reason)
	// Notifications for conditions that are not tied to a single run.
	msg := e.jobMessage(ctx, jobID, "", "/jobs/"+jobID)
	if reason == ReasonSLAExceeded || reason == ReasonRunMissed {
		e.notify.Raise(ctx, "sla", "job", jobID, msg)
	} else if reason != ReasonDisabled {
		e.notify.Resolve(ctx, "sla", "job", jobID, msg)
	}
	if drift {
		e.notify.Raise(ctx, "docker_drift", "job", jobID, msg)
	} else {
		e.notify.Resolve(ctx, "docker_drift", "job", jobID, msg)
	}
	// Independent of the shown reason: an overdue verification is reported
	// even while another warning (e.g. drift) takes precedence on the page.
	if j.Enabled && newest != nil && VerificationDue(j.CreatedAt, e.store.LatestVerifiedAt(ctx, jobID), st.VerifyIntervalDays, 7*24*time.Hour, time.Now()) {
		e.notify.Raise(ctx, "verification_overdue", "job", jobID, msg)
	} else {
		e.notify.Resolve(ctx, "verification_overdue", "job", jobID, msg)
	}
}

// refreshAllHealth runs periodically so SLA states change without runs.
func (e *Engine) refreshAllHealth(ctx context.Context) {
	list, err := e.jobs.List(ctx, "")
	if err != nil {
		return
	}
	for _, j := range list {
		e.RefreshHealth(ctx, j.ID)
	}
}
