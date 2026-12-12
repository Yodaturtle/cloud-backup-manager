//go:build integration

package integration

import (
	"bytes"
	"cloudbackupmanager/internal/mail"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/database"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/helperbin"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/notify"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/repo"
	"cloudbackupmanager/internal/repokeys"
	"cloudbackupmanager/internal/rotate"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
	"cloudbackupmanager/internal/transport"
)

func TestEncryptionAndNotifications(t *testing.T) {
	if !helperbin.Available("amd64") && !helperbin.Available("arm64") {
		t.Skip("helper binaries not built")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db := testutil.DB(t)
	box := testutil.Box(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	priv := privsession.NewStore(func() (time.Duration, time.Duration) { return time.Hour, 4 * time.Hour })
	rec := audit.NewRecorder(db, log)
	svc := servers.NewService(servers.NewStore(db, box), priv, rec, log)
	st, _ := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	js := jobs.NewStore(db)
	repoDir := t.TempDir()
	eng := engine.New(engine.NewStore(db), js, svc, repo.New(repoDir), rec, st, log)
	eng.SetTransport(transport.New(db, box))
	eng.SetKeys(repokeys.New(db, box))
	n := notify.New(db, st, box, log)
	// Notifications run through the mail module in simulation mode: the
	// messages are built and logged, nothing is sent.
	mailer := mail.New(db, st, box, log)
	n.Mail = mailer
	eng.SetNotifier(n)
	st.UpdateSection(ctx, "mail", []byte(`{"mode":"simulation","transport":"smtp","smtp_host":"smtp.example.org","smtp_port":587,"smtp_encryption":"starttls","from_address":"b@example.org"}`))
	st.UpdateSection(ctx, "notifications", []byte(`{"enabled":true,"recipients":["ops@example.org"],"send_recovery":true}`))
	subjectsOf := func() []string {
		var out []string
		list, _ := mailer.List(ctx, 100)
		for _, e := range list {
			if e.Status == "simulated" {
				out = append(out, e.Subject)
			}
		}
		return out
	}
	eng.PollInterval = 200 * time.Millisecond
	eng.Start(ctx)

	data := "/srv/cbm-it-enc"
	os.RemoveAll(data)
	os.MkdirAll(data, 0o700)
	os.WriteFile(filepath.Join(data, "secret.txt"), []byte("TOP-SECRET-CONTENT"), 0o600)
	defer os.RemoveAll(data)
	defer os.RemoveAll(data + ".moved")

	srv := trusted(t, svc, servers.Input{Username: "cbmsudo", AuthType: servers.AuthPassword, Password: "sudo-Word-1"})
	svc.HealthCheck(ctx, srv.ID)
	svc.StartPrivileged(ctx, actor, srv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("sudo-Word-1")})
	if _, err := svc.InstallHelper(ctx, actor, srv.ID, "install"); err != nil {
		t.Fatal(err)
	}
	defer svc.RemoveHelper(context.Background(), actor, srv.ID)
	saved, err := eng.SaveJob(ctx, actor, "", jobs.Input{ServerID: srv.ID, Name: "Encrypted", Enabled: true, Retention: 3,
		Schedule: jobs.Schedule{Type: "manual"}, Sources: []jobs.Source{{Path: data, Recursive: true, Critical: true}}})
	if err != nil {
		t.Fatal(err)
	}
	job := saved.Job
	if !eng.Encryption(ctx, job.ID).Enabled {
		t.Fatal("new job not encrypted by default")
	}
	r, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
	if d := waitRun(t, eng, r.ID); d.Status != engine.StatusCompleted {
		t.Fatalf("run: %+v", d)
	}
	// No object contains the plaintext.
	filepath.Walk(filepath.Join(repoDir, "jobs", job.ID, "objects"), func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			raw, _ := os.ReadFile(p)
			if strings.Contains(string(raw), "TOP-SECRET-CONTENT") || !strings.HasPrefix(string(raw), "CBMOBJ1") {
				t.Errorf("object %s stored unencrypted", p)
			}
		}
		return nil
	})
	rps, _ := eng.Store().RestorePoints(ctx, job.ID)
	eng.RequestVerify(ctx, []string{rps[0].ID})
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if p, _ := eng.Store().GetRestorePoint(ctx, rps[0].ID); p.Verification == engine.VerifyOK {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if p, _ := eng.Store().GetRestorePoint(ctx, rps[0].ID); p.Verification != engine.VerifyOK {
		t.Fatalf("verification of encrypted point: %s", p.Verification)
	}
	alt := "/srv/cbm-it-enc-restore"
	defer os.RemoveAll(alt)
	res, err := eng.StartRestore(ctx, actor, engine.RestoreRequest{RestorePointID: rps[0].ID, Scope: "job", PathMode: "alternate",
		AlternateRoot: alt, Conflict: "overwrite"}, "restore")
	if err != nil {
		t.Fatal(err)
	}
	if d := waitRestore(t, eng, res.ID); d.Status != engine.RestoreCompleted {
		t.Fatalf("restore: %+v", d)
	}
	if got, _ := os.ReadFile(alt + data + "/secret.txt"); string(got) != "TOP-SECRET-CONTENT" {
		t.Fatalf("restored content: %q", got)
	}

	// Failure → one alert (deduplicated), success → recovery.
	os.Rename(data, data+".moved")
	for i := 0; i < 2; i++ {
		r, _ = eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
		if d := waitRun(t, eng, r.ID); d.Status != engine.StatusFailed {
			t.Fatalf("run should fail: %+v", d)
		}
	}
	os.Rename(data+".moved", data)
	r, _ = eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
	waitRun(t, eng, r.ID)
	failed, recovered := 0, 0
	subjects := subjectsOf()
	for _, s := range subjects {
		// The default language is English; accept both.
		switch {
		case strings.Contains(s, "Wieder in Ordnung: Backup fehlgeschlagen"), strings.Contains(s, "Recovered: Backup failed"):
			recovered++
		case strings.Contains(s, "Backup fehlgeschlagen"), strings.Contains(s, "Backup failed"):
			failed++
		}
	}
	if failed != 1 || recovered != 1 {
		t.Fatalf("notifications: %v", subjects)
	}
}

// Disaster recovery: the central application is restored on a new host from a
// copy of /data and the master key: credentials decrypt, restore points
// verify and export; a wrong key is refused at startup.
func TestCentralApplicationRecovery(t *testing.T) {
	if !helperbin.Available("amd64") && !helperbin.Available("arm64") {
		t.Skip("helper binaries not built")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db := testutil.DB(t)
	box := testutil.Box(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := rotate.EnsureKeyCheck(ctx, db, box); err != nil {
		t.Fatal(err)
	}
	priv := privsession.NewStore(func() (time.Duration, time.Duration) { return time.Hour, 4 * time.Hour })
	rec := audit.NewRecorder(db, log)
	svc := servers.NewService(servers.NewStore(db, box), priv, rec, log)
	st, _ := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	repoDir := t.TempDir()
	eng := engine.New(engine.NewStore(db), jobs.NewStore(db), svc, repo.New(repoDir), rec, st, log)
	eng.SetTransport(transport.New(db, box))
	eng.SetKeys(repokeys.New(db, box))
	eng.PollInterval = 200 * time.Millisecond
	eng.Start(ctx)
	data := "/srv/cbm-it-central"
	os.RemoveAll(data)
	os.MkdirAll(data, 0o700)
	os.WriteFile(filepath.Join(data, "f.txt"), []byte("central recovery"), 0o600)
	defer os.RemoveAll(data)
	srv := trusted(t, svc, servers.Input{Username: "cbmsudo", AuthType: servers.AuthPassword, Password: "sudo-Word-1"})
	svc.HealthCheck(ctx, srv.ID)
	svc.StartPrivileged(ctx, actor, srv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("sudo-Word-1")})
	if _, err := svc.InstallHelper(ctx, actor, srv.ID, "install"); err != nil {
		t.Fatal(err)
	}
	defer svc.RemoveHelper(context.Background(), actor, srv.ID)
	saved, err := eng.SaveJob(ctx, actor, "", jobs.Input{ServerID: srv.ID, Name: "Central", Enabled: true, Retention: 3,
		Schedule: jobs.Schedule{Type: "manual"}, Sources: []jobs.Source{{Path: data, Recursive: true, Critical: true}}})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := eng.Enqueue(ctx, saved.Job.ID, "manual", "it", "", false)
	if d := waitRun(t, eng, r.ID); d.Status != engine.StatusCompleted {
		t.Fatalf("run: %+v", d)
	}

	// "New host": copy of the database and the repository volume.
	newDir := t.TempDir()
	snap := filepath.Join(newDir, "control.db")
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, snap); err != nil {
		t.Fatal(err)
	}
	newRepo := filepath.Join(newDir, "repository")
	if out, err := exec.Command("cp", "-a", repoDir, newRepo).CombinedOutput(); err != nil {
		t.Fatalf("copy: %v %s", err, out)
	}
	db2, err := database.Open(snap)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if _, err := database.Migrate(ctx, db2, filepath.Join(newDir, "backups")); err != nil {
		t.Fatal(err)
	}
	other, _ := cryptobox.New(bytes.Repeat([]byte{7}, 32))
	if rotate.EnsureKeyCheck(ctx, db2, other) == nil {
		t.Fatal("wrong master key accepted")
	}
	if err := rotate.EnsureKeyCheck(ctx, db2, box); err != nil {
		t.Fatal(err)
	}
	svc2 := servers.NewService(servers.NewStore(db2, box), priv, rec, log)
	if s, err := svc2.HealthCheck(ctx, srv.ID); err != nil || s.Status == servers.StatusError {
		t.Fatalf("credentials after recovery: %v %+v", err, s)
	}
	st2, _ := settings.Load(ctx, db2, config.Config{DefaultTimezone: "UTC"})
	eng2 := engine.New(engine.NewStore(db2), jobs.NewStore(db2), svc2, repo.New(newRepo), audit.NewRecorder(db2, log), st2, log)
	eng2.SetTransport(transport.New(db2, box))
	eng2.SetKeys(repokeys.New(db2, box))
	rps, _ := eng2.Store().RestorePoints(ctx, saved.Job.ID)
	if len(rps) != 1 {
		t.Fatalf("restore points after recovery: %d", len(rps))
	}
	r2 := repo.New(newRepo)
	r2.SetKeys(repokeys.New(db2, box))
	if v, err := r2.Verify(ctx, saved.Job.ID, rps[0].ID, true, nil); err != nil || !v.OK {
		t.Fatalf("verify after recovery: %v %+v", err, v)
	}
	var buf bytes.Buffer
	if _, err := r2.Export(ctx, saved.Job.ID, rps[0].ID, nil, "tar.zst", map[string]any{}, &buf); err != nil || buf.Len() == 0 {
		t.Fatalf("export after recovery: %v", err)
	}
}
