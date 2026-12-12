package engine

import (
	"context"
	"fmt"
	"time"

	"cloudbackupmanager/internal/audit"
)

// Verification states of a restore point.
const (
	VerifyIngestChecked = "ingest_checked" // structural check and object hashes at ingest
	VerifyQueued        = "queued"
	VerifyRunning       = "running"
	VerifyOK            = "verified"
	VerifyFailed        = "failed"
)

// RequestVerify queues full verifications. Restore points that
// are already queued or running are skipped. It returns the number queued.
func (e *Engine) RequestVerify(ctx context.Context, ids []string) (int, error) {
	n := 0
	for _, id := range ids {
		rp, err := e.store.GetRestorePoint(ctx, id)
		if err != nil {
			return n, err
		}
		if rp.Status == "deleted" || rp.Verification == VerifyQueued || rp.Verification == VerifyRunning {
			continue
		}
		// Mark as queued before handing it to the worker; otherwise a fast
		// worker could finish first and the late "queued" would overwrite
		// the result.
		prev := rp.Verification
		e.store.SetVerification(ctx, id, VerifyQueued, nil, false)
		select {
		case e.verifyQueue <- id:
			n++
		default:
			e.store.SetVerification(ctx, id, prev, nil, false)
			return n, &RunError{Code: "VERIFY_QUEUE_FULL", Message: "too many verifications are queued"}
		}
	}
	return n, nil
}

// VerifyScope queues the newest restore point of every job ("latest") or
// every available restore point ("all").
func (e *Engine) VerifyScope(ctx context.Context, scope string) (int, error) {
	list, err := e.store.ListRestorePoints(ctx, RPFilter{Status: "available", Limit: 1000})
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	var ids []string
	for _, rp := range list { // newest first
		if scope == "latest" && seen[rp.JobID] {
			continue
		}
		seen[rp.JobID] = true
		ids = append(ids, rp.ID)
	}
	return e.RequestVerify(ctx, ids)
}

// verifyWorker processes verifications one at a time with low priority:
// it waits while backups are running so they are not slowed down.
func (e *Engine) verifyWorker(ctx context.Context) {
	defer e.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-e.verifyQueue:
			for e.activeRuns() > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Second):
				}
			}
			e.verifyOne(ctx, id)
		}
	}
}

func (e *Engine) activeRuns() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.running)
}

func (e *Engine) verifyOne(ctx context.Context, id string) {
	rp, err := e.store.GetRestorePoint(ctx, id)
	if err != nil || rp.Status == "deleted" {
		return
	}
	e.store.SetVerification(ctx, id, VerifyRunning, nil, false)
	started := time.Now()
	res, err := e.repo.Verify(ctx, rp.JobID, rp.ID, true, nil)
	if ctx.Err() != nil {
		return // reset on the next start
	}
	// Retention may have removed the point meanwhile: then nothing is wrong.
	if cur, gerr := e.store.GetRestorePoint(context.WithoutCancel(ctx), id); gerr != nil || cur.Status == "deleted" {
		return
	}
	info := &VerifyInfo{Full: true, Seconds: time.Since(started).Seconds(), Problems: []string{}}
	state, corrupt := VerifyOK, false
	if err != nil {
		state, info.Problems = VerifyFailed, []string{err.Error()}
	} else {
		info.Objects, info.Bytes, info.Problems = res.Objects, res.Bytes, res.Problems
		if !res.OK {
			state, corrupt = VerifyFailed, res.Corrupt
		}
	}
	bg := context.WithoutCancel(ctx)
	if state == VerifyOK {
		// Before the point's state, so whoever sees "verified" also sees the
		// job's date.
		e.store.SetJobVerified(bg, rp.JobID)
	}
	e.store.SetVerification(bg, id, state, info, corrupt)
	e.audit.Record(bg, audit.Event{Actor: audit.Actor{Username: "system"}, Action: "restore_point.verified", Category: audit.CategoryBackup,
		EntityType: "restore_point", EntityID: id, Success: state == VerifyOK,
		Metadata: map[string]any{"job_id": rp.JobID, "objects": info.Objects, "problems": len(info.Problems), "corrupt": corrupt}})
	msg := e.jobMessage(bg, rp.JobID, fmt.Sprintf("%d problem(s): %v", len(info.Problems), firstN(info.Problems, 3)), "/restore-points/"+id)
	if state == VerifyOK {
		e.notify.Resolve(bg, "verification_failed", "restore_point", id, msg)
	} else {
		e.notify.Raise(bg, "verification_failed", "restore_point", id, msg)
	}
	e.RefreshHealth(bg, rp.JobID)
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// VerificationDue reports whether a job needs a complete verification:
// its last one (or, if there never was one, the job's creation) is older
// than the interval. The health warning uses the same rule with one week
// of grace, so the warning only appears when verifications fail to run.
func VerificationDue(created time.Time, lastVerified *time.Time, days int, grace time.Duration, now time.Time) bool {
	if days <= 0 {
		return false
	}
	ref := created
	if lastVerified != nil {
		ref = *lastVerified
	}
	return now.Sub(ref) > time.Duration(days)*24*time.Hour+grace
}

// ScheduleVerification queues periodic verifications: for every enabled
// job whose last complete verification is older than the interval, its
// newest restore point (or all of them with "verify all"). A point that
// was attempted within the interval is not queued again (a failed
// verification is reported on its own and needs attention, not retries).
func (e *Engine) ScheduleVerification(ctx context.Context, now time.Time) {
	st := e.settings.Get().Storage
	if st.VerifyIntervalDays <= 0 {
		return
	}
	interval := time.Duration(st.VerifyIntervalDays) * 24 * time.Hour
	js, err := e.jobs.List(ctx, "")
	if err != nil {
		return
	}
	var ids []string
	for _, j := range js {
		if !j.Enabled || !VerificationDue(j.CreatedAt, e.store.LatestVerifiedAt(ctx, j.ID), st.VerifyIntervalDays, 0, now) {
			continue
		}
		rps, err := e.store.RestorePoints(ctx, j.ID)
		if err != nil {
			continue
		}
		for _, rp := range rps {
			if rp.Status != "available" || rp.Verification == VerifyQueued || rp.Verification == VerifyRunning {
				if !st.VerifyAllPeriodic {
					break // the newest point is busy: nothing else to do now
				}
				continue
			}
			if rp.VerifiedAt != nil && now.Sub(*rp.VerifiedAt) < interval {
				if !st.VerifyAllPeriodic {
					break
				}
				continue
			}
			ids = append(ids, rp.ID)
			if !st.VerifyAllPeriodic {
				break
			}
		}
	}
	if len(ids) > 0 {
		n, _ := e.RequestVerify(ctx, ids)
		e.log.Info("periodic verification queued", "count", n)
	}
}
