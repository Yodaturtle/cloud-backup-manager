//go:build integration

package integration

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/helperbin"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/notify"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/repo"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
	"cloudbackupmanager/internal/transport"
)

func waitRun(t *testing.T, eng *engine.Engine, id string) *engine.Run {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		r, err := eng.Store().Get(context.Background(), id)
		if err == nil && engine.Terminal(r.Status) {
			return r
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("run did not finish")
	return nil
}

func TestBackupEndToEnd(t *testing.T) {
	if !helperbin.Available("amd64") && !helperbin.Available("arm64") {
		t.Skip("helper binaries not built")
	}
	if os.Getenv("CBM_IT_DIR") == "" {
		t.Skip("CBM_IT_DIR not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db := testutil.DB(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	priv := privsession.NewStore(func() (time.Duration, time.Duration) { return time.Hour, 4 * time.Hour })
	rec := audit.NewRecorder(db, log)
	svc := servers.NewService(servers.NewStore(db, testutil.Box(t)), priv, rec, log)
	st, _ := settings.Load(ctx, db, config.Config{DefaultTimezone: "UTC"})
	repoDir := t.TempDir()
	eng := engine.New(engine.NewStore(db), jobs.NewStore(db), svc, repo.New(repoDir), rec, st, log)
	eng.SetTransport(transport.New(db, testutil.Box(t)))
	// Notifications are recorded (no SMTP configured, nothing is sent).
	eng.SetNotifier(notify.New(db, st, testutil.Box(t), log))
	eng.PollInterval = 200 * time.Millisecond
	eng.Start(ctx)

	// Data readable only by root: the backup must use the helper's rights.
	data := "/srv/cbm-it-data"
	os.RemoveAll(data)
	os.MkdirAll(filepath.Join(data, "conf"), 0o700)
	os.WriteFile(filepath.Join(data, "conf", "secret.env"), []byte("TOKEN=abc\n"), 0o600)
	os.WriteFile(filepath.Join(data, "big.bin"), []byte(strings.Repeat("0123456789", 50000)), 0o644)
	os.WriteFile(filepath.Join(data, "skip.tmp"), []byte("tmp"), 0o644)
	defer os.RemoveAll(data)

	srv := trusted(t, svc, servers.Input{Username: "cbmsudo", AuthType: servers.AuthPassword, Password: "sudo-Word-1"})
	svc.HealthCheck(ctx, srv.ID)
	if _, err := svc.StartPrivileged(ctx, actor, srv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("sudo-Word-1")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InstallHelper(ctx, actor, srv.ID, "install"); err != nil {
		t.Fatal(err)
	}
	defer svc.RemoveHelper(context.Background(), actor, srv.ID)

	// File browser through backup-admin.
	listing, err := svc.ListDir(ctx, actor, srv.ID, data)
	if err != nil || listing.Total != 3 {
		t.Fatalf("list dir: %v %+v", err, listing)
	}

	in := jobs.Input{ServerID: srv.ID, Name: "IT job", Enabled: true, Retention: 1, Schedule: jobs.Schedule{Type: "manual"},
		Sources: []jobs.Source{{Path: data, Recursive: true, Critical: true, Excludes: []string{"*.tmp"}}}}
	saved, err := eng.SaveJob(ctx, actor, "", in)
	if err != nil {
		fe, _ := err.(jobs.FieldErrors)
		t.Fatalf("save job: %v %v", err, map[string]string(fe))
	}
	job := saved.Job
	if job.RemoteState != "installed" || job.PlanRevision != 1 {
		t.Fatalf("job: %+v", job)
	}
	if _, err := os.Stat(remote.ConfigDir + "/jobs/" + job.ID + ".json"); err != nil {
		t.Fatal("plan not installed remotely")
	}

	r1, err := eng.Enqueue(ctx, job.ID, "manual", "it", "first", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Enqueue(ctx, job.ID, "manual", "it", "", false); err == nil {
		t.Error("second run while active must be refused")
	}
	done := waitRun(t, eng, r1.ID)
	if done.Status != engine.StatusCompleted {
		t.Fatalf("run 1: %s %s %s events=%+v", done.Status, done.ErrorCode, done.Message, done.Events)
	}
	if done.TransferType != "full" || done.FileCount != 2 || done.RestorePointID == "" {
		t.Fatalf("run 1 stats: %+v", done)
	}
	rp := repo.New(repoDir)
	mdb, err := rp.OpenManifest(job.ID, done.RestorePointID)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	mdb.QueryRow(`SELECT COUNT(*) FROM entries WHERE path LIKE '%secret.env'`).Scan(&n)
	mdb.Close()
	if n != 1 {
		t.Fatal("root-only file missing in restore point")
	}

	// Second run: incremental, only the changed file is transferred.
	os.WriteFile(filepath.Join(data, "conf", "secret.env"), []byte("TOKEN=def\n"), 0o600)
	r2, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
	done2 := waitRun(t, eng, r2.ID)
	if done2.Status != engine.StatusCompleted || done2.TransferType != "incremental" || done2.NewObjects != 1 || done2.ChangedFiles != 1 {
		t.Fatalf("run 2: %+v", done2)
	}
	if done2.TransferredBytes >= done.TransferredBytes {
		t.Errorf("incremental transfer (%d) not smaller than full (%d)", done2.TransferredBytes, done.TransferredBytes)
	}
	// Retention 1 + first point pinned: both points remain.
	rps, _ := eng.Store().RestorePoints(ctx, job.ID)
	if len(rps) != 2 {
		t.Fatalf("restore points: %d", len(rps))
	}
	// Third run removes the unpinned second point.
	r3, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
	if d := waitRun(t, eng, r3.ID); d.Status != engine.StatusCompleted {
		t.Fatalf("run 3: %+v", d)
	}
	rps, _ = eng.Store().RestorePoints(ctx, job.ID)
	if len(rps) != 2 || !(rps[0].ID == waitRun(t, eng, r3.ID).RestorePointID || rps[1].ID == waitRun(t, eng, r3.ID).RestorePointID) {
		t.Fatalf("retention: %+v", rps)
	}
	// Every finished run has a report; it stays when its restore point
	// (run 2, removed by retention) and the run itself are gone.
	var reports []*engine.Report
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if reports, _ = eng.Store().Reports(ctx, engine.ReportFilter{JobID: job.ID}); len(reports) == 3 {
			break
		}
	}
	if len(reports) != 3 || reports[2].RunID != r1.ID || reports[1].RunID != r2.ID || reports[1].TransferType != "incremental" {
		t.Fatalf("reports: %+v", reports)
	}
	db.Exec(`DELETE FROM backup_runs WHERE id = ?`, r2.ID)
	rep, err := eng.Store().Report(ctx, reports[1].ID)
	if err != nil || rep.Data == nil || rep.Data.Run == nil || len(rep.Data.Run.Events) == 0 || len(rep.Data.Sources) == 0 || rep.ChangedFiles != 1 {
		t.Fatalf("report detail: %+v %v", rep, err)
	}
	if l, _ := eng.Store().Reports(ctx, engine.ReportFilter{JobID: job.ID, Status: "failed"}); len(l) != 0 {
		t.Fatalf("status filter: %+v", l)
	}
	// Chain view: the oldest point is the full backup with
	// the full stored size; the newer point only stores its changes.
	if rps[1].BackupType != engine.BackupTypeFull || rps[0].BackupType != engine.BackupTypeIncremental ||
		rps[0].StoredBytes == nil || rps[1].StoredBytes == nil || *rps[0].StoredBytes >= *rps[1].StoredBytes {
		t.Fatalf("chain: %+v / %+v", rps[0], rps[1])
	}
	if !rps[1].CompletedAt.After(rps[1].CreatedAt.Add(-time.Second)) {
		t.Errorf("completed_at %v before data state %v", rps[1].CompletedAt, rps[1].CreatedAt)
	}

	// Full verification and detection of a damaged object.
	waitVerify := func(id string) *engine.RestorePoint {
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			p, _ := eng.Store().GetRestorePoint(ctx, id)
			if p != nil && (p.Verification == engine.VerifyOK || p.Verification == engine.VerifyFailed) {
				return p
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("verification did not finish")
		return nil
	}
	newest := rps[0]
	if newest.Verification != engine.VerifyIngestChecked {
		t.Errorf("new restore point: %s", newest.Verification)
	}
	if n, err := eng.RequestVerify(ctx, []string{newest.ID}); err != nil || n != 1 {
		t.Fatalf("verify request: %d %v", n, err)
	}
	if p := waitVerify(newest.ID); p.Verification != engine.VerifyOK || p.VerifyDetail == nil || p.VerifyDetail.Objects == 0 {
		t.Fatalf("verification: %+v", p)
	}
	// Damage the object of big.bin (shared by all points) in place.
	obj := rp.ObjectPath(job.ID, sha256Hex(strings.Repeat("0123456789", 50000)))
	good, _ := os.ReadFile(obj)
	bad := append([]byte(nil), good...)
	bad[0] ^= 0xff
	os.WriteFile(obj, bad, 0o600)
	eng.RequestVerify(ctx, []string{newest.ID})
	if p := waitVerify(newest.ID); p.Verification != engine.VerifyFailed || p.Status != "corrupt" {
		t.Fatalf("damage not detected: %+v", p)
	}
	if j, _ := jobs.NewStore(db).Get(ctx, job.ID); j.Health != "error" || j.HealthReason != engine.ReasonCorrupt {
		t.Errorf("job health after corruption: %s %s", j.Health, j.HealthReason)
	}
	os.WriteFile(obj, good, 0o600)
	// A corrupt point can be deleted manually; its objects stay for others.
	if err := eng.DeleteRestorePoint(ctx, actor, newest.ID); err != nil {
		t.Fatalf("delete corrupt point: %v", err)
	}
	if !rp.HasObject(job.ID, sha256Hex(strings.Repeat("0123456789", 50000))) {
		t.Fatal("GC removed an object still referenced by the pinned point")
	}
	if err := eng.DeleteRestorePoint(ctx, actor, rps[1].ID); err == nil {
		t.Error("pinned restore point deleted")
	}

	// Manual change of the remote plan blocks the run.
	planFile := remote.ConfigDir + "/jobs/" + job.ID + ".json"
	orig, _ := os.ReadFile(planFile)
	os.WriteFile(planFile, []byte(strings.Replace(string(orig), `"revision":1`, `"revision":2`, 1)), 0o600)
	raw, _ := os.ReadFile(planFile)
	os.WriteFile(planFile, []byte(strings.Replace(string(raw), job.RemotePlanHash, strings.Repeat("0", 64), 1)), 0o600)
	r4, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
	d4 := waitRun(t, eng, r4.ID)
	if d4.Status != engine.StatusFailed || d4.ErrorCode != remote.CodePlanMismatch {
		t.Fatalf("plan mismatch not detected: %s %s", d4.Status, d4.ErrorCode)
	}
	os.WriteFile(planFile, orig, 0o600)

	// Editing the job installs a new plan revision.
	in.Retention = 2
	saved, err = eng.SaveJob(ctx, actor, job.ID, in)
	if err != nil || saved.Job.PlanRevision != 2 {
		t.Fatalf("update: %v", err)
	}
	// Cancel a queued run.
	r5, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
	eng.Cancel(ctx, r5.ID)
	d5 := waitRun(t, eng, r5.ID)
	if d5.Status != engine.StatusCanceled && d5.Status != engine.StatusCompleted {
		t.Fatalf("cancel: %s", d5.Status)
	}
	// Remote pending data is cleaned up after failed/canceled runs.
	pending, _ := os.ReadDir(filepath.Join(remote.StateDir, "jobs", job.ID, "pending"))
	for _, p := range pending {
		if p.Name() != r5.ID {
			t.Errorf("pending remote run left behind: %s", p.Name())
		}
	}
	// Removing the old full backup turns the next point into the full
	// backup with its full stored size.
	// The newest point was deleted above, so the server's reference state
	// lacks objects: the next run transfers all file contents at once.
	r6, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
	// (If the cancel came too late, run 5 completed and created a new
	// newest point: then nothing is missing and run 6 is incremental.)
	if d := waitRun(t, eng, r6.ID); d.Status != engine.StatusCompleted || (d5.Status == engine.StatusCanceled && d.FullBaseline != "all") {
		t.Fatalf("run after deleting the newest point: %s %s baseline=%q", d.Status, d.ErrorCode, d.FullBaseline)
	}
	chain, _ := eng.Store().RestorePoints(ctx, job.ID)
	if len(chain) != 2 || chain[0].BackupType != engine.BackupTypeIncremental || chain[0].StoredBytes == nil {
		t.Fatalf("chain before: %+v", chain)
	}
	incrementalSize := *chain[0].StoredBytes
	eng.Store().UpdateRestorePoint(ctx, chain[1].ID, false, "")
	if err := eng.DeleteRestorePoint(ctx, actor, chain[1].ID); err != nil {
		t.Fatal(err)
	}
	only, _ := eng.Store().GetRestorePoint(ctx, chain[0].ID)
	if only.BackupType != engine.BackupTypeFull || only.StoredBytes == nil || *only.StoredBytes <= incrementalSize {
		t.Fatalf("synthetic full: %+v (was %d)", only, incrementalSize)
	}
	// Deleting an incremental point in the middle of the chain keeps the
	// points before and after it completely restorable: objects are shared
	// by content and only removed when no remaining point references them.
	// Retention is 2; the oldest point is kept permanently, so three remain.
	if base, _ := eng.Store().RestorePoints(ctx, job.ID); len(base) == 1 {
		eng.Store().UpdateRestorePoint(ctx, base[0].ID, true, "")
	}
	for i, content := range []string{"TOKEN=mid\n", "TOKEN=new\n"} {
		os.WriteFile(filepath.Join(data, "conf", "secret.env"), []byte(content), 0o600)
		rn, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
		if d := waitRun(t, eng, rn.ID); d.Status != engine.StatusCompleted {
			t.Fatalf("chain run %d: %+v", i, d)
		}
	}
	three, _ := eng.Store().RestorePoints(ctx, job.ID)
	if len(three) != 3 {
		t.Fatalf("expected 3 points, got %d", len(three))
	}
	if err := eng.DeleteRestorePoint(ctx, actor, three[1].ID); err != nil {
		t.Fatal(err)
	}
	if n, err := eng.RequestVerify(ctx, []string{three[0].ID, three[2].ID}); err != nil || n != 2 {
		t.Fatalf("verify request: %d %v", n, err)
	}
	for _, id := range []string{three[0].ID, three[2].ID} {
		if p := waitVerify(id); p.Verification != engine.VerifyOK {
			t.Fatalf("point %s not restorable after deleting the middle point: %+v", id, p.VerifyDetail)
		}
	}
	newest, _ = eng.Store().GetRestorePoint(ctx, three[0].ID)
	oldest, _ := eng.Store().GetRestorePoint(ctx, three[2].ID)
	if newest.BackupType != engine.BackupTypeIncremental || oldest.BackupType != engine.BackupTypeFull || newest.StoredBytes == nil {
		t.Fatalf("chain after deleting the middle point: %+v / %+v", newest, oldest)
	}
	// Periodic complete verification: a job with frequent backups
	// is verified once its last complete verification is older than the
	// interval, even though its newest point is always young. The date is
	// kept per job, so retention cannot make it disappear.
	db.Exec(`UPDATE backup_jobs SET created_at = ?, last_full_verify_at = NULL WHERE id = ?`,
		dbtime.Format(time.Now().Add(-40*24*time.Hour)), job.ID)
	db.Exec(`UPDATE restore_points SET verification_status = 'ingest_checked', verified_at = NULL, verification_detail = '' WHERE job_id = ?`, job.ID)
	testDB = db
	if got := eng.Store().LatestVerifiedAt(ctx, job.ID); got != nil {
		t.Fatalf("last verification not reset: %v", got)
	}
	// The overdue verification is a notification event of its own.
	openOverdue := func() int {
		var n int
		db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE event_type = 'verification_overdue' AND entity_id = ? AND state = 'open'`, job.ID).Scan(&n)
		return n
	}
	eng.RefreshHealth(ctx, job.ID)
	if openOverdue() != 1 {
		t.Fatal("no notification for the overdue verification")
	}
	eng.ScheduleVerification(ctx, time.Now())
	pts, _ := eng.Store().RestorePoints(ctx, job.ID)
	if p := waitVerify(pts[0].ID); p.Verification != engine.VerifyOK {
		t.Fatalf("periodic verification of the newest point: %+v", p)
	}
	last := eng.Store().LatestVerifiedAt(ctx, job.ID)
	if last == nil || time.Since(*last) > time.Minute {
		t.Fatalf("last verification of the job not recorded: %v", last)
	}
	eng.RefreshHealth(ctx, job.ID)
	if openOverdue() != 0 {
		t.Fatal("overdue notification not resolved after the verification")
	}
	if h, reason := engine.Health(mustJob(t, eng, job.ID), nil, &pts[0].CreatedAt, false, false, last, 30, 0, time.Now()); reason == engine.ReasonVerificationOverdue {
		t.Fatalf("still overdue: %s %s", h, reason)
	}
	// Within the interval nothing is queued again.
	eng.ScheduleVerification(ctx, time.Now())
	if p, _ := eng.Store().GetRestorePoint(ctx, pts[0].ID); p.Verification == engine.VerifyQueued || p.Verification == engine.VerifyRunning {
		t.Fatal("verified again within the interval")
	}
	// Deleting the verified point keeps the job's date.
	if len(pts) > 1 {
		if err := eng.DeleteRestorePoint(ctx, actor, pts[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	if eng.Store().LatestVerifiedAt(ctx, job.ID) == nil {
		t.Fatal("job verification date lost")
	}
	// A missing source is a warning in the first run only; while it stays
	// missing, later runs note it without a warning.
	in.Sources = append(in.Sources, jobs.Source{Path: "/nonexistent/cbm-it", MissingPolicy: "warn"})
	if _, err := eng.SaveJob(ctx, actor, job.ID, in); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"source_missing", "source_still_missing"} {
		r, _ := eng.Enqueue(ctx, job.ID, "manual", "it", "", false)
		d := waitRun(t, eng, r.ID)
		found := false
		for _, e := range d.Events {
			if e.Code == want {
				found = true
			}
		}
		if d.Status != engine.StatusCompleted || !found || (i == 0) != (d.WarningCount > 0) {
			t.Fatalf("missing source run %d: %s warnings=%d events=%+v", i, d.Status, d.WarningCount, d.Events)
		}
	}
	if m := eng.Store().LastMissingSources(ctx, job.ID); !m["/nonexistent/cbm-it"] {
		t.Fatalf("missing sources: %v", m)
	}
	if err := eng.DeleteJob(ctx, actor, job.ID, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(planFile); err == nil {
		t.Error("remote plan not removed")
	}
	cancel()
	eng.Wait()
}

// testDB is the database of the running backup test (for mustJob).
var testDB *sql.DB

func mustJob(t *testing.T, eng *engine.Engine, id string) *jobs.Job {
	t.Helper()
	j, err := jobs.NewStore(testDB).Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return j
}
