package httpapi

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/repo"
)

func (a *API) pointList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := engine.RPFilter{ServerID: q.Get("server_id"), JobID: q.Get("job_id"), Status: q.Get("status"), Verification: q.Get("verification")}
	if v := q.Get("pinned"); v != "" {
		b := v == "true"
		f.Pinned = &b
	}
	for key, dst := range map[string]**time.Time{"from": &f.From, "to": &f.To} {
		if v := q.Get(key); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeFieldErrors(w, map[string]string{key: "must be an RFC 3339 time"})
				return
			}
			*dst = &t
		}
	}
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	list, err := a.engine.Store().ListRestorePoints(r.Context(), f)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (a *API) pointGet(w http.ResponseWriter, r *http.Request) {
	rp, err := a.engine.Store().GetRestorePoint(r.Context(), r.PathValue("id"))
	if err != nil || rp.Status == "deleted" {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"restore_point": rp, "statistics": a.engine.Repo().Statistics(rp.JobID, rp.ID)})
}

// pointEntries browses (?path=) or searches (?q=) the manifest.
func (a *API) pointEntries(w http.ResponseWriter, r *http.Request) {
	rp, err := a.engine.Store().GetRestorePoint(r.Context(), r.PathValue("id"))
	if err != nil || rp.Status == "deleted" {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Not found.")
		return
	}
	q := r.URL.Query()
	var listing *repo.Listing
	switch {
	case strings.TrimSpace(q.Get("q")) != "":
		listing, err = a.engine.Repo().Search(r.Context(), rp.JobID, rp.ID, strings.TrimSpace(q.Get("q")), 500)
	case q.Get("view") == "tree":
		p := q.Get("path")
		if p == "" {
			p = "/"
		}
		if !strings.HasPrefix(p, "/") {
			writeFieldErrors(w, map[string]string{"path": "must be absolute"})
			return
		}
		listing, err = a.engine.Repo().Tree(r.Context(), rp.JobID, rp.ID, p, 5000)
	case q.Get("path") != "":
		p := q.Get("path")
		if !strings.HasPrefix(p, "/") {
			writeFieldErrors(w, map[string]string{"path": "must be absolute"})
			return
		}
		listing, err = a.engine.Repo().Children(r.Context(), rp.JobID, rp.ID, p, 5000)
	default:
		listing, err = a.engine.Repo().Roots(r.Context(), rp.JobID, rp.ID)
	}
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "MANIFEST_UNREADABLE", "The manifest of this restore point cannot be read.")
		return
	}
	writeJSON(w, http.StatusOK, listing)
}

// pointCompare compares with another restore point of the same job; the
// older one is always the base.
func (a *API) pointCompare(w http.ResponseWriter, r *http.Request) {
	st := a.engine.Store()
	one, err1 := st.GetRestorePoint(r.Context(), r.PathValue("id"))
	two, err2 := st.GetRestorePoint(r.Context(), r.URL.Query().Get("with"))
	if err1 != nil || err2 != nil || one.Status == "deleted" || two.Status == "deleted" {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Not found.")
		return
	}
	if one.JobID != two.JobID || one.ID == two.ID {
		writeFieldErrors(w, map[string]string{"with": "must be another restore point of the same job"})
		return
	}
	older, newer := one, two
	if newer.CreatedAt.Before(older.CreatedAt) {
		older, newer = newer, older
	}
	cmp, err := a.engine.Repo().Compare(r.Context(), one.JobID, older.ID, newer.ID, 2000)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "MANIFEST_UNREADABLE", "A manifest cannot be read.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"from": older, "to": newer, "counts": cmp.Counts, "changes": cmp.Changes, "truncated": cmp.Truncated})
}

func (a *API) pointVerify(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	n, err := a.engine.RequestVerify(r.Context(), []string{r.PathValue("id")})
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]int{"queued": n})
}

func (a *API) pointVerifyScope(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Scope string `json:"scope"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Scope != "latest" && body.Scope != "all" {
		writeFieldErrors(w, map[string]string{"scope": "must be latest or all"})
		return
	}
	n, err := a.engine.VerifyScope(r.Context(), body.Scope)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]int{"queued": n})
}

func (a *API) pointDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	if err := a.engine.DeleteRestorePoint(r.Context(), actor(r), r.PathValue("id")); err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// repositorySummary backs the repository page.
func (a *API) repositorySummary(w http.ResponseWriter, r *http.Request) {
	list, err := a.jobs.List(r.Context(), "")
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	// Never wait for the disk measurement (a walk over every object of the
	// repository): the cached value is shown and refreshed in the
	// background; the page polls while "measuring" is true.
	su := a.storageUsage(r.Context(), r.URL.Query().Get("refresh") == "true", false)
	var measured *time.Time
	if su != nil {
		measured = &su.MeasuredAt
	}
	type jobUsage struct {
		JobID         string     `json:"job_id"`
		JobName       string     `json:"job_name"`
		ServerName    string     `json:"server_name"`
		RestorePoints int        `json:"restore_points"`
		LogicalBytes  int64      `json:"logical_bytes"`
		PhysicalBytes int64      `json:"physical_bytes"`
		Newest        *time.Time `json:"newest"`
	}
	var rows []jobUsage
	var logical, physical int64
	points := 0
	for _, j := range list {
		ju := jobUsage{JobID: j.ID, JobName: j.Name, ServerName: j.ServerName, RestorePoints: j.RestorePointCount,
			Newest: j.LastRestorePointAt}
		// Logical protected data: the sum of all restore points' logical
		// sizes (what a full copy of every point would need). Physical: the
		// stored sizes of the points (measured along the chain, from the
		// database – no directory walk).
		if rps, err := a.engine.Store().RestorePoints(r.Context(), j.ID); err == nil {
			for _, rp := range rps {
				ju.LogicalBytes += rp.LogicalBytes
				if rp.StoredBytes != nil {
					ju.PhysicalBytes += *rp.StoredBytes
				}
			}
		}
		logical += ju.LogicalBytes
		physical += ju.PhysicalBytes
		points += ju.RestorePoints
		rows = append(rows, ju)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].PhysicalBytes > rows[j].PhysicalBytes })
	saved := 0.0
	if logical > 0 && physical < logical {
		saved = float64(logical-physical) / float64(logical) * 100
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"repository":    describeRepository(RepositoryDir(a.cfg.DataDir), a.settings.Get().Storage),
		"logical_bytes": logical, "physical_bytes": physical, "saved_percent": saved, "restore_points": points,
		"jobs": orEmpty(rows), "measured_at": measured, "usage": su, "measuring": storageMeasuring(),
	})
}

func pageArgs(r *http.Request) (limit, offset int, desc bool) {
	limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ = strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset, r.URL.Query().Get("order") == "desc"
}

// pointFiles is the flat, sortable list of all files of a restore point.
func (a *API) pointFiles(w http.ResponseWriter, r *http.Request) {
	rp, err := a.engine.Store().GetRestorePoint(r.Context(), r.PathValue("id"))
	if err != nil || rp.Status == "deleted" {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Not found.")
		return
	}
	limit, offset, desc := pageArgs(r)
	list, err := a.engine.Repo().Files(r.Context(), rp.JobID, rp.ID, r.URL.Query().Get("q"), r.URL.Query().Get("sort"), desc, limit, offset)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "MANIFEST_UNREADABLE", "The manifest of this restore point cannot be read.")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// pointStoredFiles lists the files whose content this restore point newly
// stored in the repository (compared with its predecessor in the chain).
func (a *API) pointStoredFiles(w http.ResponseWriter, r *http.Request) {
	rp, err := a.engine.Store().GetRestorePoint(r.Context(), r.PathValue("id"))
	if err != nil || rp.Status == "deleted" {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Not found.")
		return
	}
	limit, offset, desc := pageArgs(r)
	prev := a.engine.Store().Predecessor(r.Context(), rp)
	list, err := a.engine.Repo().StoredFiles(r.Context(), rp.JobID, rp.ID, prev, r.URL.Query().Get("q"), r.URL.Query().Get("sort"), desc, limit, offset)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "MANIFEST_UNREADABLE", "The manifest of this restore point cannot be read.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"predecessor_id": prev, "list": list})
}
