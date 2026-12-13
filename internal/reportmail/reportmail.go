// Package reportmail sends backup reports by e-mail: a mail after runs and
// a daily or weekly summary.
package reportmail

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/mail"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/version"
)

// Mailer is the central mail module.
type Mailer interface {
	Send(ctx context.Context, m mail.Message, mc mail.Context) error
}

// Service sends report mails.
type Service struct {
	settings *settings.Service
	db       *sql.DB
	runs     *engine.Store
	jobs     *jobs.Store
	mail     Mailer
	log      *slog.Logger
	mu       sync.Mutex
	// Now is the clock (tests).
	Now func() time.Time
}

// New creates the service.
func New(st *settings.Service, db *sql.DB, runs *engine.Store, js *jobs.Store, m Mailer, log *slog.Logger) *Service {
	return &Service{settings: st, db: db, runs: runs, jobs: js, mail: m, log: log, Now: time.Now}
}

// ErrNoRecipients means no recipient is configured.
var ErrNoRecipients = errors.New("no recipients configured")

func (s *Service) lang() string {
	if s.settings.Get().General.DefaultLanguage == "de" {
		return "de"
	}
	return "en"
}

func (s *Service) loc() *time.Location {
	if l, err := time.LoadLocation(s.settings.Get().General.DefaultTimezone); err == nil {
		return l
	}
	return time.UTC
}

func (s *Service) inScope(jobID string) bool {
	cfg := s.settings.Get().ReportMail
	if len(cfg.Jobs) == 0 {
		return true
	}
	for _, id := range cfg.Jobs {
		if id == jobID {
			return true
		}
	}
	return false
}

// Result of a report: completed, warning, failed, canceled.
func Result(r *engine.Report) string {
	switch {
	case r.Status == "completed" && r.WarningCount > 0:
		return "warning"
	case r.Status == "completed":
		return "completed"
	case r.Status == "canceled":
		return "canceled"
	}
	return "failed"
}

// OnReport sends the mail of a finished run (per configuration).
func (s *Service) OnReport(ctx context.Context, r *engine.Report) {
	cfg := s.settings.Get().ReportMail
	res := Result(r)
	if cfg.PerRun == "off" || len(cfg.Recipients) == 0 || !s.inScope(r.JobID) || (cfg.PerRun == "problems" && (res == "completed" || res == "canceled")) {
		return
	}
	m := s.runMail(r)
	m.To = cfg.Recipients
	if err := s.mail.Send(context.WithoutCancel(ctx), m, mail.Context{Trigger: "report.run"}); err != nil {
		s.log.Warn("report mail not sent", "run", r.RunID, "error", err)
	}
}

// ---- summary ---------------------------------------------------------

// Slot returns the most recent scheduled time of the summary at or before
// now and the length of its period; ok is false if the summary is off.
func Slot(cfg settings.ReportMail, now time.Time, loc *time.Location) (time.Time, time.Duration, bool) {
	now = now.In(loc)
	at := time.Date(now.Year(), now.Month(), now.Day(), cfg.Hour, 0, 0, 0, loc)
	switch cfg.Summary {
	case "daily":
		if at.After(now) {
			at = at.AddDate(0, 0, -1)
		}
		return at, 24 * time.Hour, true
	case "weekly":
		// time.Weekday: Sunday = 0; settings: Monday = 1 … Sunday = 7.
		want := cfg.Weekday % 7
		for at.After(now) || int(at.Weekday()) != want {
			at = at.AddDate(0, 0, -1)
		}
		return at, 7 * 24 * time.Hour, true
	}
	return time.Time{}, 0, false
}

func (s *Service) lastSent(ctx context.Context) (time.Time, bool) {
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT last_at FROM report_mail_state WHERE kind = 'summary'`).Scan(&v); err != nil {
		return time.Time{}, false
	}
	return dbtime.Parse(v), true
}

func (s *Service) setLastSent(ctx context.Context, t time.Time) {
	s.db.ExecContext(ctx, `INSERT INTO report_mail_state (kind, last_at) VALUES ('summary', ?)
		ON CONFLICT(kind) DO UPDATE SET last_at = excluded.last_at`, dbtime.Format(t))
}

// Tick sends the summary when its time has come. The first time the
// summary is on, only the start is recorded; after a downtime the latest
// missed summary is sent once.
func (s *Service) Tick(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.settings.Get().ReportMail
	slot, period, ok := Slot(cfg, s.Now(), s.loc())
	if !ok || len(cfg.Recipients) == 0 {
		return
	}
	last, have := s.lastSent(ctx)
	if !have {
		s.setLastSent(ctx, s.Now())
		return
	}
	if !last.Before(slot) {
		return
	}
	if err := s.SendSummary(ctx, slot.Add(-period), slot, ""); err != nil && !errors.Is(err, ErrNoRecipients) {
		s.log.Warn("summary report not sent", "error", err)
	}
	// Recorded also after a failure: the mail log shows it, and the next
	// summary follows at the next slot.
	s.setLastSent(ctx, s.Now())
}

// Start checks every minute whether the summary is due.
func (s *Service) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			s.Tick(ctx)
		}
	}()
}

// LastPeriod is the period of the latest summary slot (the last 24 hours
// when the summary is off).
func (s *Service) LastPeriod() (time.Time, time.Time) {
	cfg := s.settings.Get().ReportMail
	if slot, period, ok := Slot(cfg, s.Now(), s.loc()); ok {
		return slot.Add(-period), slot
	}
	now := s.Now()
	return now.Add(-24 * time.Hour), now
}

// JobLine is one job of the summary.
type JobLine struct {
	JobID, Job, Server string
	Runs               int
	Counts             map[string]int
	Last               *engine.Report
	Transferred        int64
	Enabled            bool
}

// Summary collects the reports of a period per job; enabled jobs without
// a run appear with zero runs.
func (s *Service) Summary(ctx context.Context, from, to time.Time) ([]*JobLine, []*engine.Report, error) {
	list, err := s.runs.Reports(ctx, engine.ReportFilter{Since: &from, Until: &to, Limit: 5000})
	if err != nil {
		return nil, nil, err
	}
	lines := map[string]*JobLine{}
	problems := []*engine.Report{}
	for _, r := range list {
		if !s.inScope(r.JobID) {
			continue
		}
		l := lines[r.JobID]
		if l == nil {
			l = &JobLine{JobID: r.JobID, Job: r.JobName, Server: r.ServerName, Counts: map[string]int{}}
			lines[r.JobID] = l
		}
		l.Runs++
		res := Result(r)
		l.Counts[res]++
		l.Transferred += r.TransferredBytes
		if l.Last == nil || r.FinishedAt.After(l.Last.FinishedAt) {
			l.Last = r
		}
		if res == "failed" || res == "warning" {
			problems = append(problems, r)
		}
	}
	if s.jobs != nil {
		all, err := s.jobs.List(ctx, "")
		if err == nil {
			for _, j := range all {
				if l, ok := lines[j.ID]; ok {
					l.Enabled = j.Enabled
					continue
				}
				if j.Enabled && j.Schedule.Type != "manual" && s.inScope(j.ID) {
					lines[j.ID] = &JobLine{JobID: j.ID, Job: j.Name, Server: j.ServerName, Counts: map[string]int{}, Enabled: true}
				}
			}
		}
	}
	out := make([]*JobLine, 0, len(lines))
	for _, l := range lines {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Job) < strings.ToLower(out[j].Job) })
	sort.Slice(problems, func(i, j int) bool { return problems[i].FinishedAt.After(problems[j].FinishedAt) })
	return out, problems, nil
}

// SendSummary sends the summary of a period to the recipients.
func (s *Service) SendSummary(ctx context.Context, from, to time.Time, username string) error {
	cfg := s.settings.Get().ReportMail
	if len(cfg.Recipients) == 0 {
		return ErrNoRecipients
	}
	lines, problems, err := s.Summary(ctx, from, to)
	if err != nil {
		return err
	}
	m := s.summaryMail(from, to, lines, problems)
	m.To = cfg.Recipients
	trigger := "report.summary"
	if username != "" {
		trigger = "report.test"
	}
	return s.mail.Send(context.WithoutCancel(ctx), m, mail.Context{Trigger: trigger, Username: username})
}

// ---- rendering --------------------------------------------------------

var texts = map[string]map[string]string{
	"de": {
		"app": "Cloud Backup Manager", "completed": "Erfolgreich", "warning": "Erfolgreich mit Warnungen", "failed": "Fehlgeschlagen",
		"canceled": "Abgebrochen", "norun": "Kein Lauf", "job": "Job", "server": "Server", "result": "Ergebnis", "start": "Start", "end": "Ende",
		"duration": "Dauer", "files": "Dateien", "changed": "Neue/geänderte Dateien", "data": "Datenmenge", "transferred": "Übertragen",
		"stored": "Neu gespeichert", "warnings": "Warnungen", "details": "Details", "open": "Bericht öffnen", "runs": "Läufe",
		"last": "Letzter Lauf", "summary": "Backup-Bericht", "period": "Zeitraum", "problems": "Fehler und Warnungen",
		"jobs": "Jobs", "noproblems": "Keine Fehler und Warnungen.", "nojobs": "Keine Jobs im Zeitraum.", "trigger": "Auslöser",
		"manual": "Manuell", "scheduled": "Zeitplan", "retry": "Wiederholung", "overview": "Übersicht öffnen",
	},
	"en": {
		"app": "Cloud Backup Manager", "completed": "Successful", "warning": "Successful with warnings", "failed": "Failed",
		"canceled": "Canceled", "norun": "No run", "job": "Job", "server": "Server", "result": "Result", "start": "Start", "end": "End",
		"duration": "Duration", "files": "Files", "changed": "New/changed files", "data": "Data", "transferred": "Transferred",
		"stored": "Newly stored", "warnings": "Warnings", "details": "Details", "open": "Open report", "runs": "Runs",
		"last": "Last run", "summary": "Backup report", "period": "Period", "problems": "Failures and warnings",
		"jobs": "Jobs", "noproblems": "No failures or warnings.", "nojobs": "No jobs in the period.", "trigger": "Trigger",
		"manual": "Manual", "scheduled": "Schedule", "retry": "Retry", "overview": "Open overview",
	},
}

var colors = map[string]string{"completed": "#1e7b46", "warning": "#9a6700", "failed": "#b42318", "canceled": "#5d666e", "norun": "#b42318"}

func (s *Service) t(k string) string { return texts[s.lang()][k] }

func (s *Service) when(t time.Time) string {
	t = t.In(s.loc())
	if s.lang() == "de" {
		return t.Format("02.01.2006 15:04")
	}
	return t.Format("2006-01-02 15:04")
}

func (s *Service) day(t time.Time) string {
	t = t.In(s.loc())
	if s.lang() == "de" {
		return t.Format("02.01.2006")
	}
	return t.Format("2006-01-02")
}

func bytesText(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

func durationText(sec float64) string {
	d := time.Duration(sec) * time.Second
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
}

func (s *Service) link(path string) string {
	base := strings.TrimRight(s.settings.Get().General.ExternalURL, "/")
	if base == "" {
		return ""
	}
	return base + path
}

const htmlHead = `<!doctype html><html><head><meta charset="utf-8"></head><body style="font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:14px;color:#1d2125;margin:0;padding:24px;background:#ffffff">`

func cell(v string, extra string) string {
	return `<td style="padding:6px 10px;border-bottom:1px solid #e4e7e9;vertical-align:top;` + extra + `">` + v + `</td>`
}

func headCell(v string) string {
	return `<th style="padding:6px 10px;border-bottom:1px solid #d6dadd;text-align:left;color:#5d666e;font-weight:600">` + html.EscapeString(v) + `</th>`
}

func (s *Service) footer(path, label string) (string, string) {
	l := s.link(path)
	var h, p strings.Builder
	if l != "" {
		fmt.Fprintf(&h, `<p style="margin-top:20px"><a href="%s" style="color:#1f7a80">%s</a></p>`, html.EscapeString(l), html.EscapeString(label))
		fmt.Fprintf(&p, "\n%s: %s\n", label, l)
	}
	fmt.Fprintf(&h, `<p style="margin-top:24px;color:#8a939a;font-size:12px">%s %s</p></body></html>`, s.t("app"), version.Version)
	fmt.Fprintf(&p, "-- \n%s %s\n", s.t("app"), version.Version)
	return h.String(), p.String()
}

// runMail renders the mail of one run.
func (s *Service) runMail(r *engine.Report) mail.Message {
	res := Result(r)
	rows := [][2]string{
		{s.t("result"), s.t(res)},
		{s.t("server"), r.ServerName},
		{s.t("trigger"), s.t(r.Trigger)},
	}
	if r.StartedAt != nil {
		rows = append(rows, [2]string{s.t("start"), s.when(*r.StartedAt)})
	}
	rows = append(rows, [2]string{s.t("end"), s.when(r.FinishedAt)}, [2]string{s.t("duration"), durationText(r.DurationSeconds)},
		[2]string{s.t("files"), fmt.Sprint(r.FileCount)}, [2]string{s.t("changed"), fmt.Sprint(r.ChangedFiles)},
		[2]string{s.t("data"), bytesText(r.LogicalBytes)}, [2]string{s.t("transferred"), bytesText(r.TransferredBytes)},
		[2]string{s.t("stored"), bytesText(r.NewObjectBytes)}, [2]string{s.t("warnings"), fmt.Sprint(r.WarningCount)})
	if r.ErrorCode != "" && res != "completed" && res != "warning" {
		rows = append(rows, [2]string{s.t("details"), r.ErrorCode + ": " + r.Message})
	}
	if res == "warning" && r.Data != nil && r.Data.Run != nil {
		var w []string
		for _, e := range r.Data.Run.Events {
			if e.Level == "warning" && len(w) < 20 {
				w = append(w, e.Message)
			}
		}
		if len(w) > 0 {
			rows = append(rows, [2]string{s.t("details"), strings.Join(w, "\n")})
		}
	}
	subject := fmt.Sprintf("[%s] %s – %s", s.t("app"), s.t(res), r.JobName)
	var h, p strings.Builder
	h.WriteString(htmlHead)
	fmt.Fprintf(&h, `<h2 style="margin:0 0 4px;font-size:20px">%s: %s</h2><p style="margin:0 0 16px;color:%s;font-weight:600">%s</p>`,
		html.EscapeString(s.t("summary")), html.EscapeString(r.JobName), colors[res], html.EscapeString(s.t(res)))
	fmt.Fprintf(&p, "%s: %s\n%s\n\n", s.t("summary"), r.JobName, s.t(res))
	h.WriteString(`<table style="border-collapse:collapse;min-width:420px">`)
	for _, row := range rows {
		h.WriteString("<tr>" + cell(html.EscapeString(row[0]), "color:#5d666e;width:200px") +
			cell(strings.ReplaceAll(html.EscapeString(row[1]), "\n", "<br>"), "") + "</tr>")
		fmt.Fprintf(&p, "%s: %s\n", row[0], strings.ReplaceAll(row[1], "\n", "\n  "))
	}
	h.WriteString("</table>")
	fh, fp := s.footer("/reports?report="+r.ID, s.t("open"))
	h.WriteString(fh)
	p.WriteString(fp)
	return mail.Message{Subject: subject, Body: p.String(), HTML: h.String()}
}

// summaryMail renders the summary of a period.
func (s *Service) summaryMail(from, to time.Time, lines []*JobLine, problems []*engine.Report) mail.Message {
	totals := map[string]int{}
	missing := 0
	for _, l := range lines {
		for k, v := range l.Counts {
			totals[k] += v
		}
		if l.Runs == 0 {
			missing++
		}
	}
	period := s.day(from)
	if to.Sub(from) > 25*time.Hour {
		period = s.day(from) + " – " + s.day(to.Add(-time.Second))
	}
	state := "completed"
	switch {
	case totals["failed"] > 0 || missing > 0:
		state = "failed"
	case totals["warning"] > 0:
		state = "warning"
	}
	subject := fmt.Sprintf("[%s] %s %s – %s", s.t("app"), s.t("summary"), period, s.t(state))
	var h, p strings.Builder
	h.WriteString(htmlHead)
	fmt.Fprintf(&h, `<h2 style="margin:0 0 4px;font-size:20px">%s</h2><p style="margin:0 0 16px;color:#5d666e">%s: %s – %s</p>`,
		html.EscapeString(s.t("summary")), html.EscapeString(s.t("period")), s.when(from), s.when(to))
	fmt.Fprintf(&p, "%s\n%s: %s – %s\n\n", s.t("summary"), s.t("period"), s.when(from), s.when(to))
	h.WriteString(`<table style="border-collapse:collapse;margin-bottom:16px"><tr>`)
	for _, k := range []string{"completed", "warning", "failed", "canceled", "norun"} {
		n := totals[k]
		if k == "norun" {
			n = missing
		}
		fmt.Fprintf(&h, `<td style="padding:8px 14px;border:1px solid #e4e7e9"><div style="font-size:20px;font-weight:600;color:%s">%d</div><div style="color:#5d666e;font-size:12px">%s</div></td>`,
			colors[k], n, html.EscapeString(s.t(k)))
		fmt.Fprintf(&p, "%s: %d\n", s.t(k), n)
	}
	h.WriteString("</tr></table>")
	fmt.Fprintf(&h, `<h3 style="font-size:15px;margin:16px 0 6px">%s</h3>`, html.EscapeString(s.t("jobs")))
	fmt.Fprintf(&p, "\n%s\n", s.t("jobs"))
	if len(lines) == 0 {
		fmt.Fprintf(&h, `<p>%s</p>`, html.EscapeString(s.t("nojobs")))
		fmt.Fprintf(&p, "%s\n", s.t("nojobs"))
	} else {
		h.WriteString(`<table style="border-collapse:collapse;width:100%"><tr>` + headCell(s.t("job")) + headCell(s.t("server")) +
			headCell(s.t("runs")) + headCell(s.t("last")) + headCell(s.t("transferred")) + "</tr>")
		for _, l := range lines {
			last, color := s.t("norun"), colors["norun"]
			if l.Last != nil {
				res := Result(l.Last)
				last, color = s.t(res)+" · "+s.when(l.Last.FinishedAt), colors[res]
			}
			h.WriteString("<tr>" + cell(html.EscapeString(l.Job), "") + cell(html.EscapeString(l.Server), "") + cell(fmt.Sprint(l.Runs), "") +
				cell(html.EscapeString(last), "color:"+color) + cell(bytesText(l.Transferred), "") + "</tr>")
			fmt.Fprintf(&p, "- %s (%s): %d %s, %s: %s, %s\n", l.Job, l.Server, l.Runs, s.t("runs"), s.t("last"), last, bytesText(l.Transferred))
		}
		h.WriteString("</table>")
	}
	fmt.Fprintf(&h, `<h3 style="font-size:15px;margin:20px 0 6px">%s</h3>`, html.EscapeString(s.t("problems")))
	fmt.Fprintf(&p, "\n%s\n", s.t("problems"))
	if len(problems) == 0 {
		fmt.Fprintf(&h, `<p>%s</p>`, html.EscapeString(s.t("noproblems")))
		fmt.Fprintf(&p, "%s\n", s.t("noproblems"))
	} else {
		h.WriteString(`<table style="border-collapse:collapse;width:100%"><tr>` + headCell(s.t("end")) + headCell(s.t("job")) +
			headCell(s.t("result")) + headCell(s.t("details")) + "</tr>")
		for i, r := range problems {
			if i >= 100 {
				break
			}
			res := Result(r)
			detail := r.Message
			if r.ErrorCode != "" && res == "failed" {
				detail = r.ErrorCode + ": " + r.Message
			} else if res == "warning" {
				detail = fmt.Sprintf("%d %s", r.WarningCount, s.t("warnings"))
			}
			l := s.link("/reports?report=" + r.ID)
			job := html.EscapeString(r.JobName)
			if l != "" {
				job = fmt.Sprintf(`<a href="%s" style="color:#1f7a80">%s</a>`, html.EscapeString(l), job)
			}
			h.WriteString("<tr>" + cell(s.when(r.FinishedAt), "white-space:nowrap") + cell(job, "") +
				cell(html.EscapeString(s.t(res)), "color:"+colors[res]) + cell(html.EscapeString(detail), "") + "</tr>")
			fmt.Fprintf(&p, "- %s %s: %s – %s\n", s.when(r.FinishedAt), r.JobName, s.t(res), detail)
		}
		h.WriteString("</table>")
	}
	fh, fp := s.footer("/reports", s.t("overview"))
	h.WriteString(fh)
	p.WriteString(fp)
	return mail.Message{Subject: subject, Body: p.String(), HTML: h.String()}
}
