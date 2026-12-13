package httpapi

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/engine"
)

func (a *API) restorePreview(w http.ResponseWriter, r *http.Request) {
	var req engine.RestoreRequest
	if !decode(w, r, &req) {
		return
	}
	ctx, cancel := remoteCtx(r)
	defer cancel()
	pv, err := a.engine.PreviewRestore(ctx, actor(r), req)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pv)
}

// restoreStart starts a restore (administrator, step-up, privileged
// session on the target).
func (a *API) restoreStart(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	var req engine.RestoreRequest
	if !decode(w, r, &req) {
		return
	}
	target := req.TargetServerID
	if target == "" {
		if rp, err := a.engine.Store().GetRestorePoint(r.Context(), req.RestorePointID); err == nil {
			target = rp.ServerID
		}
	}
	// Fail early without privileged session; the restore itself uses it.
	if _, err := a.priv.Use(currentUser(r).ID, target); err != nil {
		a.writeServerError(w, r, err)
		return
	}
	res, err := a.engine.StartRestore(r.Context(), actor(r), req, "restore")
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

func (a *API) restoreList(w http.ResponseWriter, r *http.Request) {
	list, err := a.engine.ListRestores(r.Context(), r.URL.Query().Get("job_id"))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (a *API) restoreGet(w http.ResponseWriter, r *http.Request) {
	res, err := a.engine.GetRestore(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) restoreCancel(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	if err := a.engine.CancelRestore(r.PathValue("id")); err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// jobTestRestore runs a test restore below the test root.
func (a *API) jobTestRestore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RestorePointID string `json:"restore_point_id"`
	}
	if !decode(w, r, &body) {
		return
	}
	j, err := a.jobs.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	if _, err := a.priv.Use(currentUser(r).ID, j.ServerID); err != nil {
		a.writeServerError(w, r, err)
		return
	}
	res, err := a.engine.TestRestore(r.Context(), actor(r), j.ID, body.RestorePointID)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

func (a *API) exportCreate(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	var body struct {
		Format string   `json:"format"`
		Paths  []string `json:"paths"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Format == "" {
		body.Format = "tar.zst"
	}
	x, err := a.engine.CreateExport(r.Context(), actor(r), r.PathValue("id"), body.Format, body.Paths)
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, x)
}

func (a *API) exportList(w http.ResponseWriter, r *http.Request) {
	list, err := a.engine.ListExports(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (a *API) exportGet(w http.ResponseWriter, r *http.Request) {
	x, err := a.engine.GetExport(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, x)
}

// exportDownload streams a ready export.
func (a *API) exportDownload(w http.ResponseWriter, r *http.Request) {
	x, err := a.engine.GetExport(r.Context(), r.PathValue("id"))
	if err != nil || x.Status != "ready" {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Not found.")
		return
	}
	f, err := os.Open(a.engine.ExportFile(x))
	if err != nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Not found.")
		return
	}
	defer f.Close()
	name := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			return c
		}
		return '-'
	}, x.JobName) + "-" + x.RPCreatedAt.UTC().Format("20060102-150405") + "." + x.Format
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.Header().Set("Content-Length", fmt.Sprint(x.SizeBytes))
	w.Header().Set("X-Content-SHA256", x.SHA256)
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "export.downloaded", Category: audit.CategoryRestore,
		EntityType: "export", EntityID: x.ID, Success: true})
	http.ServeContent(w, r, name, x.CreatedAt, f)
}

func (a *API) exportDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.engine.DeleteExport(r.Context(), r.PathValue("id")); err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// pointStacks lists the compose projects of a restore point with their
// paths (restore or download of whole stacks).
func (a *API) pointStacks(w http.ResponseWriter, r *http.Request) {
	list, err := a.engine.PointStacks(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}
