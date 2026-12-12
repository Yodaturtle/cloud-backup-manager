package httpapi

import (
	"errors"
	"net/http"
	"path"
	"strings"
	"time"

	"cloudbackupmanager/internal/docker"
	"cloudbackupmanager/internal/remote"
)

// dockerHints annotates images for the UI (database: live backups may be
// inconsistent; cache: likely cache data, never excluded automatically).
func dockerHints(scan *remote.DockerScan) map[string][]string {
	hints := map[string][]string{}
	for _, c := range scan.Containers {
		var h []string
		if docker.IsDatabaseImage(c.Image) {
			h = append(h, "database")
		}
		if docker.IsCacheImage(c.Image) {
			h = append(h, "cache")
		}
		if len(h) > 0 {
			hints[c.Name] = h
		}
	}
	return hints
}

func (a *API) dockerGet(w http.ResponseWriter, r *http.Request) {
	scan, at, err := a.docker.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, docker.ErrNoScan) {
		writeJSON(w, http.StatusOK, map[string]any{"scan": nil})
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scan": scan, "scanned_at": at, "stale": time.Since(at) > docker.CacheTTL,
		"hints": dockerHints(scan)})
}

// dockerScan runs a new discovery (administrator, privileged session).
func (a *API) dockerScan(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	ctx, cancel := remoteCtx(r)
	defer cancel()
	// No assumed directory layout: everything that belongs to a stack is
	// read from the containers and the compose model.
	scan, err := a.servers.DockerScan(ctx, actor(r), id, "")
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	if err := a.docker.Save(r.Context(), id, scan); err != nil {
		a.internalError(w, r, err)
		return
	}
	// Drift is part of the job health.
	if list, err := a.jobs.List(r.Context(), id); err == nil {
		for _, j := range list {
			a.engine.RefreshHealth(r.Context(), j.ID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"scan": scan, "scanned_at": time.Now().UTC(), "stale": false, "hints": dockerHints(scan)})
}

func (a *API) dockerComposeAnalyze(w http.ResponseWriter, r *http.Request) {
	var body struct {
		File string `json:"file"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !strings.HasPrefix(body.File, "/") || path.Clean(body.File) != body.File {
		writeFieldErrors(w, map[string]string{"file": "must be an absolute path"})
		return
	}
	ctx, cancel := remoteCtx(r)
	defer cancel()
	info, err := a.servers.ComposeAnalyze(ctx, actor(r), r.PathValue("id"), body.File, "")
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}
