// Package retention removes stored data whose retention period has passed.
// All periods come from the "retention" settings section; 0 keeps the data
// permanently. A run is idempotent and safe to repeat at any time.
package retention

import (
	"context"
	"database/sql"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/settings"
)

// Categories in a fixed order; keys match the settings fields.
const (
	Audit          = "audit"
	RunHistory     = "run_history"
	Reports        = "reports"
	RestoreHistory = "restore_history"
	Notifications  = "notifications"
	DeletedPoints  = "deleted_points"
	DirectoryCache = "directory_cache"
	ApplicationLog = "application_log"
	MailLog        = "mail_log"
)

// Categories lists all categories handled by a run.
var Categories = []string{Audit, RunHistory, RestoreHistory, Notifications, DeletedPoints, DirectoryCache, ApplicationLog, MailLog}

// Rotator is the application log file; Rotate closes the current file so
// that its content ages as one unit.
type Rotator interface {
	Rotate() error
	Path() string
}

// Result describes one run.
type Result struct {
	At      time.Time        `json:"at"`
	Removed map[string]int64 `json:"removed"`
	Errors  []string         `json:"errors"`
}

// Sweeper runs the cleanup.
type Sweeper struct {
	db       *sql.DB
	settings *settings.Service
	audit    *audit.Recorder
	log      *slog.Logger
	appLog   Rotator

	mu   sync.Mutex
	last *Result
	next time.Time
}

// New builds a sweeper. appLog may be nil.
func New(db *sql.DB, st *settings.Service, rec *audit.Recorder, log *slog.Logger, appLog Rotator) *Sweeper {
	return &Sweeper{db: db, settings: st, audit: rec, log: log, appLog: appLog}
}

// Next returns the time of the next scheduled run (zero before Start).
func (s *Sweeper) Next() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next
}

// Last returns the most recent result, nil before the first run.
func (s *Sweeper) Last() *Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return nil
	}
	r := *s.last
	return &r
}

// terminal run and restore states; running work is never touched.
const runTerminal = `('completed', 'failed', 'canceled', 'interrupted')`
const restoreTerminal = `('completed', 'failed', 'canceled')`

// Run removes everything older than its period. actor is empty for the
// scheduled run.
func (s *Sweeper) Run(ctx context.Context, now time.Time, actor audit.Actor) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.settings.Get().Retention
	res := Result{At: now.UTC(), Removed: map[string]int64{}, Errors: []string{}}
	cutoff := func(days int) string { return dbtime.Format(now.Add(-time.Duration(days) * 24 * time.Hour)) }
	exec := func(cat string, days int, queries ...string) {
		if days <= 0 {
			return
		}
		c := cutoff(days)
		for _, q := range queries {
			out, err := s.db.ExecContext(ctx, q, c)
			if err != nil {
				res.Errors = append(res.Errors, cat+": "+err.Error())
				continue
			}
			n, _ := out.RowsAffected()
			res.Removed[cat] += n
		}
	}
	exec(Audit, r.AuditDays, `DELETE FROM audit_events WHERE created_at < ?`)
	// A run stays as long as it belongs to an existing restore point and
	// while it is the latest or latest completed run of its job (status,
	// schedule and size estimates are derived from them).
	exec(RunHistory, r.RunHistoryDays, `DELETE FROM backup_runs WHERE finished_at IS NOT NULL AND finished_at < ?
		AND status IN `+runTerminal+`
		AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.run_id = backup_runs.id AND rp.status <> 'deleted')
		AND id <> (SELECT r2.id FROM backup_runs r2 WHERE r2.job_id = backup_runs.job_id ORDER BY r2.created_at DESC LIMIT 1)
		AND id <> COALESCE((SELECT r3.id FROM backup_runs r3 WHERE r3.job_id = backup_runs.job_id AND r3.status = 'completed'
			ORDER BY r3.created_at DESC LIMIT 1), '')`)
	exec(Reports, r.ReportDays, `DELETE FROM backup_reports WHERE finished_at < ?`)
	exec(RestoreHistory, r.RestoreHistoryDays,
		`DELETE FROM restores WHERE finished_at IS NOT NULL AND finished_at < ? AND status IN `+restoreTerminal,
		`DELETE FROM exports WHERE status = 'expired' AND created_at < ?`)
	exec(Notifications, r.NotificationDays, `DELETE FROM notifications WHERE state = 'resolved' AND resolved_at < ?`)
	exec(DeletedPoints, r.DeletedPointDays, `DELETE FROM restore_points WHERE status = 'deleted' AND deleted_at < ?`)
	exec(DirectoryCache, r.DirectoryCacheDays, `DELETE FROM sso_seen WHERE last_seen_at < ?`)
	// Queued messages stay until delivered or finally failed.
	exec(MailLog, r.MailLogDays, `DELETE FROM mail_log WHERE created_at < ? AND status <> 'queued'`)
	if s.appLog != nil {
		// The current file is closed once per run, so each file covers
		// at most the time between two runs and can expire as a whole.
		if err := s.appLog.Rotate(); err != nil {
			res.Errors = append(res.Errors, ApplicationLog+": "+err.Error())
		}
		if r.ApplicationLogDays > 0 {
			n, err := removeOldLogs(s.appLog.Path(), now.Add(-time.Duration(r.ApplicationLogDays)*24*time.Hour))
			res.Removed[ApplicationLog] += n
			if err != nil {
				res.Errors = append(res.Errors, ApplicationLog+": "+err.Error())
			}
		}
	}
	var total int64
	for _, n := range res.Removed {
		total += n
	}
	if total > 0 || len(res.Errors) > 0 || actor.UserID != "" {
		meta := map[string]any{"errors": len(res.Errors)}
		for k, v := range res.Removed {
			meta[k] = v
		}
		if actor.UserID == "" {
			actor = audit.Actor{Username: "system"}
		}
		s.audit.Record(ctx, audit.Event{Actor: actor, Action: "retention.cleanup", Category: audit.CategorySystem,
			EntityType: "retention", Success: len(res.Errors) == 0, Metadata: meta})
	}
	if len(res.Errors) > 0 {
		s.log.Warn("retention cleanup incomplete", "errors", strings.Join(res.Errors, "; "))
	}
	s.last = &res
	return res
}

// removeOldLogs deletes rotated files (<base>.<n>) last written before
// cutoff. The current file is never removed.
func removeOldLogs(base string, cutoff time.Time) (int64, error) {
	entries, err := os.ReadDir(filepath.Dir(base))
	if err != nil {
		return 0, err
	}
	prefix := filepath.Base(base) + "."
	var n int64
	var firstErr error
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(strings.TrimPrefix(name, prefix)); err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(filepath.Dir(base), name)); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		n++
	}
	return n, firstErr
}

// FirstDelay is the time until the first run after startup: shortly after
// the start, but a full day while the retention periods were never saved,
// so that an update does not delete existing data before the operator
// could review the defaults.
func FirstDelay(stored bool) time.Duration {
	if stored {
		return 2 * time.Minute
	}
	return 24 * time.Hour
}

// Start runs the cleanup after FirstDelay and then once a day.
func (s *Sweeper) Start(ctx context.Context) {
	delay := FirstDelay(s.settings.RetentionStored())
	s.mu.Lock()
	s.next = time.Now().Add(delay)
	s.mu.Unlock()
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-timer.C:
				s.Run(ctx, now, audit.Actor{})
				s.mu.Lock()
				s.next = now.Add(24 * time.Hour)
				s.mu.Unlock()
				timer.Reset(24 * time.Hour)
			}
		}
	}()
}
