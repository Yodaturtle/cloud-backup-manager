package engine

import (
	"context"
	"time"

	"cloudbackupmanager/internal/jobs"
)

// missedWindow is how long a missed schedule is still executed after a
// restart.
const missedWindow = 2 * time.Hour

func nextRun(j *jobs.Job, after time.Time) *time.Time {
	if !j.Enabled {
		return nil
	}
	loc, err := time.LoadLocation(j.Timezone)
	if err != nil {
		return nil
	}
	if t, ok := j.Schedule.Next(after, loc); ok {
		return &t
	}
	return nil
}

// PreviewSchedule returns the next n executions (wizard preview).
func PreviewSchedule(s jobs.Schedule, tz string, n int) []time.Time {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil
	}
	var out []time.Time
	t := time.Now()
	for i := 0; i < n; i++ {
		next, ok := s.Next(t, loc)
		if !ok {
			break
		}
		out = append(out, next)
		t = next
	}
	return out
}

// StartScheduler recomputes next run times, runs missed schedules once and
// enqueues due jobs every 30 seconds.
func (e *Engine) StartScheduler(ctx context.Context) {
	e.catchUp(ctx, time.Now())
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		lastHourly := time.Time{}
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				e.tick(ctx, now)
				if now.Sub(lastHourly) >= time.Hour {
					lastHourly = now
					e.refreshAllHealth(ctx)
					e.ScheduleVerification(ctx, now)
					e.cleanupExports(ctx, now)
					e.checkRepositorySpace(ctx)
				}
			}
		}
	}()
}

// catchUp runs after startup: a schedule missed by less than two hours is
// executed once; all next run times are recomputed.
func (e *Engine) catchUp(ctx context.Context, now time.Time) {
	list, err := e.jobs.List(ctx, "")
	if err != nil {
		e.log.Error("scheduler cannot list jobs", "error", err)
		return
	}
	for _, j := range list {
		if j.Enabled && j.RemoteState == "installed" && j.Schedule.Type != "manual" {
			if loc, err := time.LoadLocation(j.Timezone); err == nil {
				if prev, ok := j.Schedule.Previous(now, loc); ok && now.Sub(prev) < missedWindow {
					last, _ := e.store.LastStarted(ctx, j.ID)
					if last == nil || last.Before(prev) {
						if _, err := e.Enqueue(ctx, j.ID, "scheduled", "scheduler", "", false); err == nil {
							e.log.Info("missed schedule executed after restart", "job", j.ID)
						}
					}
				}
			}
		}
		e.jobs.SetNextRun(ctx, j.ID, nextRun(j, now))
	}
}

func (e *Engine) tick(ctx context.Context, now time.Time) {
	due, err := e.jobs.Due(ctx, now)
	if err != nil {
		e.log.Error("scheduler query failed", "error", err)
		return
	}
	for _, id := range due {
		j, err := e.jobs.Get(ctx, id)
		if err != nil {
			continue
		}
		if _, err := e.Enqueue(ctx, id, "scheduled", "scheduler", "", false); err != nil {
			e.log.Info("scheduled run skipped", "job", id, "reason", err.Error())
		}
		e.jobs.SetNextRun(ctx, id, nextRun(j, now))
	}
}
