package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/reportmail"
)

// reportList lists backup reports; filters: job_id, status, since, until
// (RFC 3339) and limit.
func (a *API) reportList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := engine.ReportFilter{JobID: q.Get("job_id"), Status: q.Get("status")}
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	for key, dst := range map[string]**time.Time{"since": &f.Since, "until": &f.Until} {
		if v := q.Get(key); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeFieldErrors(w, map[string]string{key: "RFC 3339 time"})
				return
			}
			*dst = &t
		}
	}
	list, err := a.engine.Store().Reports(r.Context(), f)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list, "retention_days": a.settings.Get().Retention.ReportDays})
}

// reportGet returns a report with its detail and whether run, restore
// point and job still exist.
func (a *API) reportGet(w http.ResponseWriter, r *http.Request) {
	rep, err := a.engine.Store().Report(r.Context(), r.PathValue("id"))
	if errors.Is(err, engine.ErrNotFound) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Report not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	links := map[string]bool{}
	if _, err := a.engine.Store().Get(r.Context(), rep.RunID); err == nil {
		links["run"] = true
	}
	if rep.RestorePointID != "" {
		if rp, err := a.engine.Store().GetRestorePoint(r.Context(), rep.RestorePointID); err == nil && rp.Status != "deleted" {
			links["restore_point"] = true
		}
	}
	if _, err := a.jobs.Get(r.Context(), rep.JobID); err == nil {
		links["job"] = true
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rep, "links": links})
}

// reportMailTest sends the summary of the latest period to the configured
// recipients now.
func (a *API) reportMailTest(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	if a.reportMail == nil {
		writeError(w, http.StatusConflict, "MAIL_NOT_CONFIGURED", "Report mails are not available.")
		return
	}
	from, to := a.reportMail.LastPeriod()
	err := a.reportMail.SendSummary(r.Context(), from, to, currentUser(r).Username)
	if errors.Is(err, reportmail.ErrNoRecipients) {
		writeFieldErrors(w, map[string]string{"recipients": "add at least one recipient"})
		return
	}
	if err != nil {
		writeErrorDetail(w, http.StatusBadGateway, "MAIL_FAILED", "The report could not be sent.", map[string]any{"detail": err.Error()})
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "report.mail_test", Category: audit.CategoryConfiguration,
		EntityType: "settings", EntityID: "report_mail", Success: true})
	writeJSON(w, http.StatusOK, map[string]any{"from": from, "to": to})
}
