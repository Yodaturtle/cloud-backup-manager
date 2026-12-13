package reportmail

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/mail"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
)

type fakeMail struct{ sent []mail.Message }

func (f *fakeMail) Send(_ context.Context, m mail.Message, _ mail.Context) error {
	f.sent = append(f.sent, m)
	return nil
}

func TestSlot(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Berlin")
	now := time.Date(2026, 12, 13, 6, 30, 0, 0, loc) // Sunday
	at, period, ok := Slot(settings.ReportMail{Summary: "daily", Hour: 7}, now, loc)
	if !ok || !at.Equal(time.Date(2026, 12, 12, 7, 0, 0, 0, loc)) || period != 24*time.Hour {
		t.Fatalf("daily before the hour: %v %v", at, ok)
	}
	at, _, _ = Slot(settings.ReportMail{Summary: "daily", Hour: 6}, now, loc)
	if !at.Equal(time.Date(2026, 12, 13, 6, 0, 0, 0, loc)) {
		t.Fatalf("daily after the hour: %v", at)
	}
	// Weekly on Monday 7:00: the Monday before.
	at, period, _ = Slot(settings.ReportMail{Summary: "weekly", Weekday: 1, Hour: 7}, now, loc)
	if !at.Equal(time.Date(2026, 12, 7, 7, 0, 0, 0, loc)) || period != 7*24*time.Hour {
		t.Fatalf("weekly: %v", at)
	}
	// Sunday = 7, later today: last Sunday.
	at, _, _ = Slot(settings.ReportMail{Summary: "weekly", Weekday: 7, Hour: 8}, now, loc)
	if !at.Equal(time.Date(2026, 12, 6, 8, 0, 0, 0, loc)) {
		t.Fatalf("weekly sunday: %v", at)
	}
	if _, _, ok := Slot(settings.ReportMail{Summary: "off"}, now, loc); ok {
		t.Fatal("off")
	}
}

func insertReport(t *testing.T, ctx context.Context, s *Service, id, job, status string, warnings int, finished time.Time) {
	t.Helper()
	data, _ := json.Marshal(engine.ReportData{Run: &engine.Run{Events: []engine.Event{{Level: "warning", Message: "source /srv/x is missing"}}}})
	if _, err := s.db.ExecContext(ctx, `INSERT INTO backup_reports (id, run_id, job_id, job_name, server_id, server_name, status, trigger, finished_at,
		warning_count, error_code, message, transferred_bytes, data_json, created_at) VALUES (?, ?, ?, ?, 's1', 'srv', ?, 'scheduled', ?, ?, ?, ?, 2048, ?, ?)`,
		id, "run-"+id, job, "Job "+job, status, dbtime.Format(finished), warnings, map[bool]string{true: "SSH_UNREACHABLE"}[status == "failed"],
		map[bool]string{true: "host unreachable"}[status == "failed"], string(data), dbtime.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestReportMails(t *testing.T) {
	ctx := context.Background()
	db := testutil.DB(t)
	st, err := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	fm := &fakeMail{}
	s := New(st, db, engine.NewStore(db), nil, fm, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	insertReport(t, ctx, s, "a", "j1", "completed", 0, now.Add(-3*time.Hour))
	insertReport(t, ctx, s, "b", "j1", "completed", 2, now.Add(-2*time.Hour))
	insertReport(t, ctx, s, "c", "j2", "failed", 0, now.Add(-1*time.Hour))
	insertReport(t, ctx, s, "d", "j3", "completed", 0, now.Add(-72*time.Hour))
	raw, _ := json.Marshal(settings.ReportMail{Recipients: []string{"ops@example.org"}, PerRun: "problems", Summary: "daily", Hour: 8, Weekday: 1, Jobs: []string{}})
	if _, err := st.UpdateSection(ctx, "report_mail", raw); err != nil {
		t.Fatal(err)
	}

	// After each run: only problems.
	for _, id := range []string{"a", "b", "c"} {
		rep, _ := s.runs.Report(ctx, id)
		s.OnReport(ctx, rep)
	}
	if len(fm.sent) != 2 || !strings.Contains(fm.sent[0].Subject, "Successful with warnings – Job j1") ||
		!strings.Contains(fm.sent[0].Body, "source /srv/x is missing") || !strings.Contains(fm.sent[1].HTML, "SSH_UNREACHABLE: host unreachable") {
		t.Fatalf("run mails: %+v", fm.sent)
	}

	// Summary: the first tick only records the start, the next slot sends.
	fm.sent = nil
	s.Tick(ctx)
	if len(fm.sent) != 0 {
		t.Fatal("summary sent at the first tick")
	}
	now = now.Add(24 * time.Hour)
	s.Tick(ctx)
	s.Tick(ctx)
	if len(fm.sent) != 1 {
		t.Fatalf("summary mails: %d", len(fm.sent))
	}
	m := fm.sent[0]
	if m.To[0] != "ops@example.org" || !strings.Contains(m.Subject, "Backup report 2026-12-13 – Failed") {
		t.Fatalf("summary subject: %q", m.Subject)
	}
	// Period 2026-12-13 08:00 – 2026-12-14 08:00: no report of it (all are earlier).
	if strings.Contains(m.Body, "Job j1") {
		t.Fatalf("summary period: %s", m.Body)
	}
	// Explicit period with the three recent reports, limited to job j2.
	fm.sent = nil
	raw, _ = json.Marshal(settings.ReportMail{Recipients: []string{"ops@example.org"}, PerRun: "off", Summary: "daily", Hour: 8, Weekday: 1, Jobs: []string{"j2"}})
	st.UpdateSection(ctx, "report_mail", raw)
	if err := s.SendSummary(ctx, now.Add(-48*time.Hour), now, "admin"); err != nil {
		t.Fatal(err)
	}
	b := fm.sent[0].Body
	if !strings.Contains(b, "Job j2") || strings.Contains(b, "Job j1") || !strings.Contains(b, "Failed: 1") || !strings.Contains(fm.sent[0].HTML, "<table") {
		t.Fatalf("summary content: %s", b)
	}
	// Per-run mails are off now.
	rep, _ := s.runs.Report(ctx, "c")
	s.OnReport(ctx, rep)
	if len(fm.sent) != 1 {
		t.Fatal("run mail although off")
	}
}
