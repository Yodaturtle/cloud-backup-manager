//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/helperbin"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/repo"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
	"cloudbackupmanager/internal/transport"
)

func waitRestore(t *testing.T, eng *engine.Engine, id string) *engine.Restore {
	t.Helper()
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		r, err := eng.GetRestore(context.Background(), id)
		if err == nil && (r.Status == engine.RestoreCompleted || r.Status == engine.RestoreFailed || r.Status == engine.RestoreCanceled) {
			return r
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("restore did not finish")
	return nil
}

func TestRestoreEndToEnd(t *testing.T) {
	if !helperbin.Available("amd64") && !helperbin.Available("arm64") {
		t.Skip("helper binaries not built")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db := testutil.DB(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	priv := privsession.NewStore(func() (time.Duration, time.Duration) { return time.Hour, 4 * time.Hour })
	rec := audit.NewRecorder(db, log)
	svc := servers.NewService(servers.NewStore(db, testutil.Box(t)), priv, rec, log)
	st, _ := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	js := jobs.NewStore(db)
	eng := engine.New(engine.NewStore(db), js, svc, repo.New(t.TempDir()), rec, st, log)
	eng.SetTransport(transport.New(db, testutil.Box(t)))
	eng.PollInterval = 200 * time.Millisecond
	eng.Start(ctx)

	data := "/srv/cbm-it-restore-src"
	alt := "/srv/cbm-it-restore-alt"
	os.RemoveAll(data)
	os.RemoveAll(alt)
	os.MkdirAll(filepath.Join(data, "secret"), 0o700)
	os.WriteFile(filepath.Join(data, "secret", "key.pem"), []byte("PRIVATE"), 0o600)
	os.Chown(filepath.Join(data, "secret", "key.pem"), 1234, 5678)
	os.WriteFile(filepath.Join(data, "config.yml"), []byte("v: 1\n"), 0o644)
	defer os.RemoveAll(data)
	defer os.RemoveAll(alt)

	srv := trusted(t, svc, servers.Input{Username: "cbmsudo", AuthType: servers.AuthPassword, Password: "sudo-Word-1"})
	svc.HealthCheck(ctx, srv.ID)
	if _, err := svc.StartPrivileged(ctx, actor, srv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("sudo-Word-1")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InstallHelper(ctx, actor, srv.ID, "install"); err != nil {
		t.Fatal(err)
	}
	defer svc.RemoveHelper(context.Background(), actor, srv.ID)
	saved, err := eng.SaveJob(ctx, actor, "", jobs.Input{ServerID: srv.ID, Name: "Restore IT", Enabled: true, Retention: 5,
		Schedule: jobs.Schedule{Type: "manual"}, Sources: []jobs.Source{{Path: data, Recursive: true, Critical: true}}})
	if err != nil {
		t.Fatal(err)
	}
	job := saved.Job
	run, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
	if d := waitRun(t, eng, run.ID); d.Status != engine.StatusCompleted {
		t.Fatalf("backup: %+v", d)
	}
	rps, _ := eng.Store().RestorePoints(ctx, job.ID)
	rpID := rps[0].ID

	// Preview to an alternate root.
	req := engine.RestoreRequest{RestorePointID: rpID, Scope: "job", PathMode: "alternate", AlternateRoot: alt, Conflict: "overwrite"}
	pv, err := eng.PreviewRestore(ctx, actor, req)
	if err != nil || pv.FilesCreate != 2 || pv.TotalBytes != 12 || len(pv.UnknownUIDs) == 0 {
		t.Fatalf("preview: %v %+v", err, pv)
	}
	// Restore to the alternate root: owner, mode, content.
	r, err := eng.StartRestore(ctx, actor, req, "restore")
	if err != nil {
		t.Fatal(err)
	}
	if done := waitRestore(t, eng, r.ID); done.Status != engine.RestoreCompleted {
		t.Fatalf("alternate restore: %s %s %s", done.Status, done.ErrorCode, done.Message)
	}
	fi, err := os.Stat(alt + data + "/secret/key.pem")
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Sys().(*syscall.Stat_t).Uid != 1234 {
		t.Fatalf("restored file: %v %v", err, fi)
	}
	// Nothing is left in the upload or staging areas.
	if m, _ := filepath.Glob("/tmp/cbm-upload.*"); len(m) != 0 {
		t.Errorf("upload left behind: %v", m)
	}
	if m, _ := filepath.Glob(remote.StateDir + "/staging/restore-*"); len(m) != 0 {
		t.Errorf("staging left behind: %v", m)
	}

	// Original paths without confirmation are refused.
	if _, err := eng.StartRestore(ctx, actor, engine.RestoreRequest{RestorePointID: rpID, Scope: "job", PathMode: "original"}, "restore"); err == nil {
		t.Fatal("original path restore without confirmation accepted")
	}
	// Original path restore of one file with safety backup.
	os.WriteFile(filepath.Join(data, "config.yml"), []byte("broken"), 0o644)
	r, err = eng.StartRestore(ctx, actor, engine.RestoreRequest{RestorePointID: rpID, Scope: "paths", Paths: []string{filepath.Join(data, "config.yml")},
		PathMode: "original", Conflict: "overwrite", SafetyBackup: true, Confirm: true}, "restore")
	if err != nil {
		t.Fatal(err)
	}
	done := waitRestore(t, eng, r.ID)
	if done.Status != engine.RestoreCompleted || done.SafetyRunID == "" {
		t.Fatalf("original restore: %+v", done)
	}
	if raw, _ := os.ReadFile(filepath.Join(data, "config.yml")); string(raw) != "v: 1\n" {
		t.Fatalf("file not restored: %s", raw)
	}
	var res remote.RestoreResult
	json.Unmarshal(done.Result, &res)
	if res.Written != 1 || res.VerifiedFiles != 1 {
		t.Errorf("result: %+v", res)
	}
	if rps2, _ := eng.Store().RestorePoints(ctx, job.ID); len(rps2) != 2 {
		t.Errorf("safety backup did not create a restore point")
	}

	// Test restore: restored below the test root, verified and removed.
	tr, err := eng.TestRestore(ctx, actor, job.ID, rpID)
	if err != nil {
		t.Fatal(err)
	}
	if done := waitRestore(t, eng, tr.ID); done.Status != engine.RestoreCompleted {
		t.Fatalf("test restore: %+v", done)
	}
	if _, err := os.Stat(remote.TestRestoreRoot + "/" + job.ID); err == nil {
		t.Error("test restore data not removed")
	}
	if j, _ := js.Get(ctx, job.ID); j.LastTestRestoreAt == nil {
		t.Error("last test restore not recorded")
	}

	// Export (download full backup).
	x, err := eng.CreateExport(ctx, actor, rpID, "tar.zst", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if x, _ = eng.GetExport(ctx, x.ID); x.Status != "running" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if x.Status != "ready" || x.Files != 2 || !strings.HasPrefix(x.SHA256, "") {
		t.Fatalf("export: %+v", x)
	}
	if _, err := os.Stat(eng.ExportFile(x)); err != nil {
		t.Fatal("export file missing")
	}
	eng.DeleteExport(ctx, x.ID)
	if _, err := os.Stat(eng.ExportFile(x)); err == nil {
		t.Error("export not deleted")
	}
}
