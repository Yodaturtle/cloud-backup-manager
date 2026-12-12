package httpapi

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/version"
)

// notificationView is the notifications section for the API.
func notificationView(n settings.Notifications) map[string]any {
	return map[string]any{"enabled": n.Enabled, "recipients": n.Recipients, "events": n.Events,
		"send_recovery": n.SendRecovery, "available_events": settings.NotificationEvents}
}

func (a *API) notificationList(w http.ResponseWriter, r *http.Request) {
	list, err := a.notifier.List(r.Context(), 100)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (a *API) jobEncrypt(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	if err := a.engine.EncryptJob(r.Context(), actor(r), r.PathValue("id")); err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, a.engine.Encryption(r.Context(), r.PathValue("id")))
}

// jobRecoveryGuide renders a Markdown recovery document.
func (a *API) jobRecoveryGuide(w http.ResponseWriter, r *http.Request) {
	j, err := a.jobs.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	srv, _ := a.servers.Store().Get(r.Context(), j.ServerID)
	var b strings.Builder
	fmt.Fprintf(&b, "# Recovery guide: %s\n\n", j.Name)
	fmt.Fprintf(&b, "Generated %s by Cloud Backup Manager %s.\n\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"), version.Version)
	b.WriteString("## Server\n\n")
	if srv != nil {
		docker := "no"
		if srv.DockerDetected != nil && *srv.DockerDetected {
			docker = "yes " + srv.DockerVersion
		}
		fmt.Fprintf(&b, "- Name: %s\n- Address: %s:%d\n- SSH user: %s\n- System: %s %s (%s)\n- Docker: %s\n\n", srv.Name, srv.Host, srv.SSHPort,
			srv.Username, srv.OSName, srv.OSVersion, srv.Architecture, docker)
	}
	b.WriteString("## Protected sources\n\n| Path | Origin |\n|---|---|\n")
	projects := map[string]bool{}
	var volumes []string
	for _, s := range j.Sources {
		origin := "file system"
		if s.Origin != nil {
			origin = "docker " + s.Origin.Role
			if s.Origin.Project != "" {
				origin += " · " + s.Origin.Project
				projects[s.Origin.Project] = true
			}
			if s.Origin.Service != "" {
				origin += "/" + s.Origin.Service
			}
			if s.Origin.Volume != "" {
				volumes = append(volumes, s.Origin.Volume)
			}
		}
		if s.Sensitive {
			origin += " (confidential)"
		}
		fmt.Fprintf(&b, "| `%s` | %s |\n", s.Path, origin)
	}
	if len(projects) > 0 || len(volumes) > 0 {
		b.WriteString("\n## Docker\n\n")
		for p := range projects {
			fmt.Fprintf(&b, "- Compose project: `%s`\n", p)
		}
		for _, v := range volumes {
			fmt.Fprintf(&b, "- Named volume: `%s`\n", v)
		}
		for _, st := range j.FollowStacks {
			fmt.Fprintf(&b, "- Followed compose project `%s`: volumes, bind mounts and files added later are backed up as well; "+
				"the restore point's file list shows everything it contains.\n", st.Project)
		}
		b.WriteString("\nRequired software on a new server: Docker Engine with the compose plugin.\n")
	}
	fmt.Fprintf(&b, "\n## Consistency\n\n")
	rules := jobs.StackRules(j.Consistency)
	if len(rules) == 0 {
		fmt.Fprintf(&b, "- Mode: %s\n", j.Consistency.Mode)
	}
	for _, r := range rules {
		name := r.Project
		if name == "" {
			name = "standalone containers"
		}
		fmt.Fprintf(&b, "- %s: %s %s\n", name, r.Mode, strings.Join(r.Containers, ", "))
	}
	if j.Consistency.PreCommand != "" {
		b.WriteString("- Command before/after the backup is configured\n")
	}
	b.WriteString("\n## Latest restore points\n\n")
	if rps, err := a.engine.Store().RestorePoints(r.Context(), j.ID); err == nil {
		for i, rp := range rps {
			if i == 5 {
				break
			}
			fmt.Fprintf(&b, "- %s · %d files · verification: %s\n", rp.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"), rp.FileCount, rp.Verification)
		}
	}
	if j.LastTestRestoreAt != nil {
		fmt.Fprintf(&b, "\nLast successful test restore: %s\n", j.LastTestRestoreAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	b.WriteString(`
## Restore steps (new server)

1. Install and update Linux, harden SSH, create the backup user.
2. Install Docker if the job protects Docker resources.
3. In Cloud Backup Manager: change the server address or add a new server,
   confirm the new host key, start admin rights, install the remote helper.
4. Choose the restore point, restore to the original paths.
5. Start the compose projects (` + "`docker compose up -d`" + `) and check the service.

Required outside this system: the application master key and a copy of
/data (see the recovery bundle).
`)
	name := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' {
			return c
		}
		return '-'
	}, j.Name)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="recovery-guide-`+name+`.md"`)
	w.Write([]byte(b.String()))
}

// recoveryBundle streams a tar.gz with a consistent database snapshot and
// a description. It never contains the master key.
func (a *API) recoveryBundle(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	tmpDir := filepath.Join(a.cfg.DataDir, "tmp")
	os.MkdirAll(tmpDir, 0o700)
	snap := filepath.Join(tmpDir, "bundle-"+ids.New()+".db")
	defer os.Remove(snap)
	if _, err := a.db.ExecContext(r.Context(), `VACUUM INTO ?`, snap); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "system.recovery_bundle", Category: audit.CategorySecurity, Success: true})
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="cloud-backup-manager-recovery-`+time.Now().UTC().Format("20060102-150405")+`.tar.gz"`)
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	readme := fmt.Sprintf(`Cloud Backup Manager recovery bundle
Created: %s
Version: %s
Master key ID: %s

Contents
- control.db: snapshot of the control database (settings, users, servers,
  jobs, restore point metadata, wrapped repository keys).

This bundle cannot decrypt stored credentials or the repository without
the application master key, which is NOT included. Keep the master key,
this bundle and a copy of the repository volume in separate safe places.
`, dbtime.Now(), version.Version, a.box.KeyID())
	add := func(name string, data []byte) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now(), Typeflag: tar.TypeReg})
		tw.Write(data)
	}
	add("README.txt", []byte(readme))
	if f, err := os.Open(snap); err == nil {
		st, _ := f.Stat()
		tw.WriteHeader(&tar.Header{Name: "control.db", Mode: 0o600, Size: st.Size(), ModTime: time.Now(), Typeflag: tar.TypeReg})
		buf := make([]byte, 1<<20)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				tw.Write(buf[:n])
			}
			if err != nil {
				break
			}
		}
		f.Close()
	}
	tw.Close()
	gz.Close()
}

func (a *API) jobGC(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	gc, err := a.engine.CollectGarbage(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		a.writeJobError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, gc)
}
