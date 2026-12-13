package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"cloudbackupmanager/internal/engine"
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
