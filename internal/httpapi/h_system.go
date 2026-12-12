package httpapi

import (
	"bufio"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/version"
)

// RepositoryInfo describes the storage backing the repository.
type RepositoryInfo struct {
	Path           string `json:"path"`
	Filesystem     string `json:"filesystem"`
	MountPoint     string `json:"mount_point"`
	TotalBytes     uint64 `json:"total_bytes"`
	FreeBytes      uint64 `json:"free_bytes"`
	UsedBytes      uint64 `json:"used_bytes"`
	FreePercent    int    `json:"free_percent"`
	Writable       bool   `json:"writable"`
	Level          string `json:"level"` // ok, warning, critical, error
	Message        string `json:"message,omitempty"`
	FormatVersion  int    `json:"format_version"`
	NetworkStorage bool   `json:"network_storage"`
}

var networkFilesystems = map[string]bool{"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true,
	"fuse.sshfs": true, "glusterfs": true, "ceph": true, "9p": true}

// describeRepository collects capacity and filesystem information. It never
// fails; problems are reported through Level and Message.
func describeRepository(dir string, st settings.Storage) RepositoryInfo {
	info := RepositoryInfo{Path: dir, FormatVersion: version.RepositoryFormatVersion, Level: "ok"}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		info.Level, info.Message = "error", "repository directory cannot be created"
		return info
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err == nil {
		bs := uint64(fs.Bsize)
		info.TotalBytes = fs.Blocks * bs
		info.FreeBytes = fs.Bavail * bs
		if info.TotalBytes >= fs.Bfree*bs {
			info.UsedBytes = info.TotalBytes - fs.Bfree*bs
		}
		// Like df: the share refers to the space usable by the application
		// (used + available); blocks reserved for root are not counted.
		if usable := info.UsedBytes + info.FreeBytes; usable > 0 {
			info.FreePercent = int(info.FreeBytes * 100 / usable)
		}
	}
	info.MountPoint, info.Filesystem = mountFor(dir)
	info.NetworkStorage = networkFilesystems[info.Filesystem]
	info.Writable = repositoryWritable(dir) == nil
	switch {
	case !info.Writable:
		info.Level, info.Message = "error", "repository is not writable"
	case info.TotalBytes > 0 && info.FreePercent < st.CriticalFreePercent:
		info.Level, info.Message = "critical", "free space below critical threshold"
	case info.TotalBytes > 0 && info.FreePercent < st.WarningFreePercent:
		info.Level, info.Message = "warning", "free space below warning threshold"
	}
	return info
}

// mountFor returns the longest mount point containing path and its type.
func mountFor(path string) (string, string) {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return "", ""
	}
	defer f.Close()
	abs, err := filepath.EvalSymlinks(path)
	if err != nil {
		abs = path
	}
	best, typ := "", ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		mp := strings.ReplaceAll(fields[1], `\040`, " ")
		if (abs == mp || strings.HasPrefix(abs, strings.TrimSuffix(mp, "/")+"/")) && len(mp) >= len(best) {
			best, typ = mp, fields[2]
		}
	}
	return best, typ
}

func (a *API) repositoryInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, describeRepository(RepositoryDir(a.cfg.DataDir), a.settings.Get().Storage))
}

func (a *API) systemInfo(w http.ResponseWriter, r *http.Request) {
	s := a.settings.Get()
	info := map[string]any{
		"version":                 version.Version,
		"repository_format":       version.RepositoryFormatVersion,
		"remote_protocol":         version.RemoteProtocolVersion,
		"schema_version":          a.schema,
		"go_version":              runtime.Version(),
		"started_at":              dbtime.Format(a.started),
		"uptime_seconds":          int64(time.Since(a.started).Seconds()),
		"timezone":                s.General.DefaultTimezone,
		"recovery_confirmed":      s.System.RecoveryConfirmed,
		"recovery_confirmed_at":   s.System.RecoveryConfirmedAt,
		"initialized_at":          s.System.InitializedAt,
		"master_key_id":           a.box.KeyID(),
		"locked_settings":         a.settings.Locked(),
		"passkeys_available":      s.General.ExternalURL != "",
		"active_privileged_count": len(a.priv.ListForUser(currentUser(r).ID)),
	}
	// Key status.
	if list, err := a.jobs.List(r.Context(), ""); err == nil {
		enc := 0
		for _, j := range list {
			if a.engine.Encryption(r.Context(), j.ID).Enabled {
				enc++
			}
		}
		info["repository_encryption"] = map[string]int{"jobs_total": len(list), "jobs_encrypted": enc}
	}
	// Paths are only relevant for administrators.
	if currentUser(r).Role == "administrator" {
		info["data_dir"] = a.cfg.DataDir
		info["master_key_file"] = a.cfg.MasterKeyFile
	}
	writeJSON(w, http.StatusOK, info)
}

// selfCheck is one item of the system self check.
type selfCheck struct {
	ID     string `json:"id"`
	Status string `json:"status"` // ok, warning, error
	Detail string `json:"detail,omitempty"`
}

func (a *API) systemSelfCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	checks := []selfCheck{}
	add := func(id string, ok bool, warnOnly bool, detail string) {
		st := "ok"
		if !ok {
			st = "error"
			if warnOnly {
				st = "warning"
			}
		}
		checks = append(checks, selfCheck{ID: id, Status: st, Detail: detail})
	}
	add("database", a.db.PingContext(ctx) == nil, false, "")
	var integrity string
	if err := a.db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&integrity); err != nil {
		integrity = err.Error()
	}
	add("database_integrity", integrity == "ok", false, integrity)
	add("migrations", a.schema > 0, false, "schema "+strconv.Itoa(a.schema))
	add("master_key", a.box != nil, false, a.box.KeyID())
	repo := describeRepository(RepositoryDir(a.cfg.DataDir), a.settings.Get().Storage)
	add("repository_writable", repo.Writable, false, repo.Path)
	add("repository_space", repo.Level == "ok", repo.Level == "warning", repo.Message)
	for _, sub := range []string{"logs", "cache"} {
		p := filepath.Join(a.cfg.DataDir, sub)
		add("directory_"+sub, repositoryWritable(p) == nil, true, p)
	}
	s := a.settings.Get()
	add("external_url", s.General.ExternalURL != "", true, s.General.ExternalURL)
	add("recovery_confirmed", s.System.RecoveryConfirmed, true, "")
	overall := "ok"
	for _, c := range checks {
		if c.Status == "error" {
			overall = "error"
			break
		}
		if c.Status == "warning" {
			overall = "warning"
		}
	}
	a.audit.Record(ctx, audit.Event{Actor: actor(r), Action: "system.self_check", Category: audit.CategorySystem,
		EntityType: "system", Success: overall != "error", Metadata: map[string]any{"result": overall}})
	writeJSON(w, http.StatusOK, map[string]any{"status": overall, "checks": checks, "checked_at": dbtime.Now()})
}

// systemRecoveryConfirm records that the administrator stored the master key
// and recovery information outside the application.
func (a *API) systemRecoveryConfirm(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirmed bool `json:"confirmed"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !body.Confirmed {
		writeFieldErrors(w, map[string]string{"confirmed": "must be true"})
		return
	}
	u := currentUser(r)
	if err := a.settings.UpdateSystem(r.Context(), func(s *settings.System) {
		s.RecoveryConfirmed, s.RecoveryConfirmedAt, s.RecoveryConfirmedBy = true, dbtime.Now(), u.Username
	}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "system.recovery_confirmed",
		Category: audit.CategorySecurity, EntityType: "system", Success: true})
	writeJSON(w, http.StatusOK, map[string]bool{"recovery_confirmed": true})
}

func (a *API) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	counts, err := a.servers.Store().CountByStatus(ctx)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	list, err := a.servers.Store().List(ctx)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	// Warnings and notes: servers, jobs and the repository,
	// each with a concrete cause. Severity "error" or "warning".
	attention := []map[string]any{}
	for _, s := range list {
		if s.Status == "error" || s.Status == "warning" {
			attention = append(attention, map[string]any{"kind": "server", "id": s.ID, "name": s.Name, "status": s.Status,
				"status_code": s.StatusCode, "status_message": s.StatusMessage})
		}
	}
	jobList, err := a.jobs.List(ctx, "")
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	jobCounts := map[string]int{}
	enabled := 0
	for _, j := range jobList {
		jobCounts[j.Health]++
		if j.Enabled {
			enabled++
		}
		if j.Enabled && (j.Health == "error" || j.Health == "warning") {
			item := map[string]any{"kind": "job", "id": j.ID, "name": j.Name, "status": j.Health, "status_code": j.HealthReason,
				"server_name": j.ServerName, "last_success": j.LastRestorePointAt}
			if j.LastRun != nil {
				item["run_id"] = j.LastRun.ID
			}
			attention = append(attention, item)
		}
	}
	st0 := a.settings.Get()
	if repo := describeRepository(RepositoryDir(a.cfg.DataDir), st0.Storage); repo.Level != "ok" {
		level := "warning"
		if repo.Level == "critical" || repo.Level == "error" {
			level = "error"
		}
		attention = append(attention, map[string]any{"kind": "repository", "status": level, "status_code": "repository_" + repo.Level,
			"free_percent": repo.FreePercent})
	}
	stats, err := a.engine.Store().DashboardStats(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	recent, _, err := a.audit.List(ctx, auditFilterForRole(currentUser(r).Role, 10))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	st := a.settings.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":            map[string]any{"total": total, "by_status": counts},
		"jobs":               map[string]any{"total": len(jobList), "enabled": enabled, "by_health": jobCounts},
		"stats":              stats,
		"attention":          attention,
		"repository":         describeRepository(RepositoryDir(a.cfg.DataDir), st.Storage),
		"usage":              a.storageUsage(ctx, false, false),
		"recent_activity":    orEmpty(recent),
		"recovery_confirmed": st.System.RecoveryConfirmed,
		"version":            version.Version,
	})
}
