//go:build integration

package integration

import (
	"archive/zip"
	"context"
	"fmt"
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
	"cloudbackupmanager/internal/docker"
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

// installFakeDocker puts the scripted Docker CLI into /usr/local/bin, where
// sudo's secure_path finds it. It refuses to replace a real Docker CLI.
func installFakeDocker(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("docker"); err == nil {
		if raw, _ := os.ReadFile("/usr/local/bin/docker"); !strings.Contains(string(raw), "Fake Docker CLI") {
			t.Skip("a real docker CLI is installed; not replacing it")
		}
	}
	fixtures, _ := filepath.Abs("../fixtures/fake-docker")
	state := "/tmp/fake-docker"
	if out, err := exec.Command("sh", filepath.Join(fixtures, "setup.sh"), state).CombinedOutput(); err != nil {
		t.Fatalf("setup: %v %s", err, out)
	}
	raw, _ := os.ReadFile(filepath.Join(fixtures, "docker"))
	if err := os.WriteFile("/usr/local/bin/docker", raw, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.Remove("/usr/local/bin/docker")
		os.RemoveAll(state)
		os.RemoveAll("/srv/fixture")
	})
	return state
}

func TestDockerBackup(t *testing.T) {
	if !helperbin.Available("amd64") && !helperbin.Available("arm64") {
		t.Skip("helper binaries not built")
	}
	state := installFakeDocker(t)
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
	ds := docker.NewStore(db)
	eng.SetDocker(ds)
	eng.PollInterval = 200 * time.Millisecond
	eng.Start(ctx)

	srv := trusted(t, svc, servers.Input{Username: "cbmsudo", AuthType: servers.AuthPassword, Password: "sudo-Word-1"})
	svc.HealthCheck(ctx, srv.ID)
	if _, err := svc.StartPrivileged(ctx, actor, srv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("sudo-Word-1")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InstallHelper(ctx, actor, srv.ID, "install"); err != nil {
		t.Fatal(err)
	}
	defer svc.RemoveHelper(context.Background(), actor, srv.ID)

	// Discovery through backup-admin (root) and the sudo-reset environment.
	scan, err := svc.DockerScan(ctx, actor, srv.ID, "/srv/fixture")
	if err != nil || !scan.Available || len(scan.Containers) != 5 || len(scan.Projects) != 2 {
		t.Fatalf("scan: %v %+v", err, scan)
	}
	if raw, _ := os.ReadFile(filepath.Join(state, "calls.log")); !strings.Contains(string(raw), "compose -p webapp") {
		t.Errorf("compose config not called: %s", raw)
	}
	ds.Save(ctx, srv.ID, scan)

	var proj remote.ComposeInfo
	for _, p := range scan.Projects {
		if p.Project == "webapp" {
			proj = p
		}
	}
	origin := func(role, service, volume string) *jobs.Origin {
		return &jobs.Origin{Kind: "docker", Role: role, Project: "webapp", Service: service, Volume: volume}
	}
	in := jobs.Input{ServerID: srv.ID, Name: "Webapp", Enabled: true, Retention: 3, Schedule: jobs.Schedule{Type: "custom", Cron: "15 3 * * *"},
		// Per stack: webapp stopped completely, of the queue stack only
		// worker (its cache keeps running).
		Consistency: remote.Consistency{Mode: "stacks", Stacks: []remote.StackRule{{Project: "webapp", Mode: "stop_compose"},
			{Project: "queue", Mode: "stop_containers", Containers: []string{"queue-worker"}}}}, Priority: "low",
		Artifacts: []remote.PlanArtifact{{Name: "db dump", Command: "echo dump > /srv/fixture/dumps/db.sql",
			OutputPath: "/srv/fixture/dumps/db.sql", CleanupCommand: "rm -f /srv/fixture/dumps/db.sql", Critical: true}},
		Sources: []jobs.Source{
			{Path: proj.ConfigFiles[0], Critical: true, Origin: origin("compose_file", "", "")},
			{Path: proj.Secrets[0], Critical: true, Sensitive: true, Origin: origin("secret", "", "")},
			{Path: "/srv/fixture/docker-data/volumes/webapp_data/_data", Recursive: true, Critical: true, Origin: origin("volume", "app", "webapp_data")},
			{Path: "/srv/fixture/docker-data/volumes/webapp_db/_data", Recursive: true, Critical: true, Origin: origin("volume", "db", "webapp_db")},
			{Path: "/srv/fixture/docker-data/volumes/queue_spool/_data", Recursive: true, Critical: true,
				Origin: &jobs.Origin{Kind: "docker", Role: "volume", Project: "queue", Service: "worker", Volume: "queue_spool"}},
		}}
	pv, err := eng.PreviewJob(ctx, actor, in)
	if err != nil || pv.Files < 5 || len(pv.Sources) != 5 {
		t.Fatalf("preview scan: %v %+v", err, pv)
	}
	saved, err := eng.SaveJob(ctx, actor, "", in)
	if err != nil {
		fe, _ := err.(jobs.FieldErrors)
		t.Fatalf("save: %v %v", err, map[string]string(fe))
	}
	r, _ := eng.Enqueue(ctx, saved.Job.ID, "manual", "it", "", false)
	done := waitRun(t, eng, r.ID)
	if done.Status != engine.StatusCompleted {
		t.Fatalf("run: %s %s %s", done.Status, done.ErrorCode, done.Message)
	}
	codes := map[string]bool{}
	for _, e := range done.Events {
		codes[e.Code] = true
	}
	if !codes["containers_stopped"] || !codes["artifact_created"] {
		t.Errorf("events: %+v", done.Events)
	}
	if _, err := os.Stat("/srv/fixture/dumps/db.sql"); err == nil {
		t.Error("artifact not cleaned up")
	}
	if saved.Job.NextRunAt == nil {
		t.Error("custom schedule has no next run")
	}
	calls, _ := os.ReadFile(filepath.Join(state, "calls.log"))
	if strings.Count(string(calls), "stop --time 120") != 3 || strings.Count(string(calls), "\nstart ") != 3 ||
		strings.Contains(string(calls), "stop --time 120 eeee") {
		t.Errorf("stop/start calls:\n%s", calls)
	}
	table, _ := os.ReadFile(filepath.Join(state, "containers.tab"))
	if strings.Count(string(table), "\trunning") != 4 {
		t.Errorf("containers not running again: %s", table)
	}
	// Restore of the compose file to the original path starts the project.
	rps, _ := eng.Store().RestorePoints(ctx, saved.Job.ID)
	os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644)
	res, err := eng.StartRestore(ctx, actor, engine.RestoreRequest{RestorePointID: rps[0].ID, Scope: "paths", Paths: []string{proj.ConfigFiles[0]},
		PathMode: "original", Conflict: "overwrite", StartCompose: true, Confirm: true}, "restore")
	if err != nil {
		t.Fatal(err)
	}
	if d := waitRestore(t, eng, res.ID); d.Status != engine.RestoreCompleted {
		t.Fatalf("restore: %+v", d)
	}
	calls, _ = os.ReadFile(filepath.Join(state, "calls.log"))
	if !strings.Contains(string(calls), "compose -p webapp --project-directory /srv/fixture/stacks/webapp -f /srv/fixture/stacks/webapp/compose.yml up -d") {
		t.Errorf("compose project not started:\n%s", calls)
	}
	//: a deleted named volume is recreated and refilled.
	os.RemoveAll("/srv/fixture/docker-data/volumes/webapp_db")
	res, err = eng.StartRestore(ctx, actor, engine.RestoreRequest{RestorePointID: rps[0].ID, Scope: "paths",
		Paths: []string{"/srv/fixture/docker-data/volumes/webapp_db/_data"}, PathMode: "original", Conflict: "overwrite", Confirm: true}, "restore")
	if err != nil {
		t.Fatal(err)
	}
	if d := waitRestore(t, eng, res.ID); d.Status != engine.RestoreCompleted {
		t.Fatalf("volume restore: %+v", d)
	}
	calls, _ = os.ReadFile(filepath.Join(state, "calls.log"))
	if !strings.Contains(string(calls), "volume create webapp_db") {
		t.Errorf("volume not recreated:\n%s", calls)
	}
	if entries, _ := os.ReadDir("/srv/fixture/docker-data/volumes/webapp_db/_data"); len(entries) == 0 {
		t.Error("volume content not restored")
	}
	// Mount added to app (php.ini bind) is not covered → drift warning.
	eng.RefreshHealth(ctx, saved.Job.ID)
	j, _ := js.Get(ctx, saved.Job.ID)
	if j.Health != "warning" || j.HealthReason != engine.ReasonDockerDrift {
		t.Errorf("drift health: %s %s %+v", j.Health, j.HealthReason, docker.DetectDrift(j, scan))
	}

	// Followed stack: the same job now follows the webapp
	// stack. The uncovered php.ini bind mount is added by the runner on
	// the next run instead of being a warning, and the job is healthy.
	in.FollowStacks = []remote.PlanStack{{Project: "webapp"}}
	saved, err = eng.SaveJob(ctx, actor, saved.Job.ID, in)
	if err != nil {
		fe, _ := err.(jobs.FieldErrors)
		t.Fatalf("save with followed stack: %v %v", err, map[string]string(fe))
	}
	r, _ = eng.Enqueue(ctx, saved.Job.ID, "manual", "it", "", false)
	done = waitRun(t, eng, r.ID)
	if done.Status != engine.StatusCompleted {
		t.Fatalf("followed run: %s %s %s", done.Status, done.ErrorCode, done.Message)
	}
	added := false
	for _, e := range done.Events {
		if e.Code == "stack_part_added" && strings.Contains(fmt.Sprint(e.Params), "php.ini") {
			added = true
		}
	}
	if !added {
		t.Errorf("php.ini not added by the followed stack: %+v", done.Events)
	}
	rps, _ = eng.Store().RestorePoints(ctx, saved.Job.ID)
	if found, _ := eng.Repo().Files(ctx, saved.Job.ID, rps[0].ID, "php.ini", "path", false, 10, 0); found == nil || found.Total == 0 {
		t.Error("php.ini missing in the restore point")
	}
	eng.RefreshHealth(ctx, saved.Job.ID)
	if j, _ = js.Get(ctx, saved.Job.ID); j.HealthReason == engine.ReasonDockerDrift {
		t.Errorf("followed stack still reported as drift: %+v", docker.DetectDrift(j, scan))
	}
	// Whole stacks of a restore point: compose file, volume and the bind
	// mount added by the followed stack; the restore stops and starts
	// only this project.
	all, err := eng.PointStacks(ctx, rps[0].ID)
	var stacks []engine.PointStack
	for _, st := range all {
		if st.Project == "webapp" {
			stacks = append(stacks, st)
		}
	}
	if err != nil || len(stacks) != 1 || stacks[0].WorkingDir != "/srv/fixture/stacks/webapp" || !stacks[0].Followed ||
		strings.Join(stacks[0].ComposeFiles, ",") != "/srv/fixture/stacks/webapp/compose.yml,/srv/fixture/stacks/webapp/compose.override.yml" {
		t.Fatalf("point stacks: %+v %v", all, err)
	}
	roles := map[string]bool{}
	for _, it := range stacks[0].Parts {
		roles[it.Role] = true
		if strings.Contains(it.Path, "php.ini") {
			roles["php.ini"] = true
		}
	}
	if !roles["compose_file"] || !roles["volume"] || !roles["php.ini"] {
		t.Fatalf("stack parts: %+v", stacks[0].Parts)
	}
	os.WriteFile(filepath.Join(state, "calls.log"), nil, 0o644)
	res, err = eng.StartRestore(ctx, actor, engine.RestoreRequest{RestorePointID: rps[0].ID, Scope: "stacks", Stacks: []string{"webapp"},
		PathMode: "original", Conflict: "overwrite", StopContainers: true, StartCompose: true, Confirm: true}, "restore")
	if err != nil {
		t.Fatal(err)
	}
	if d := waitRestore(t, eng, res.ID); d.Status != engine.RestoreCompleted {
		t.Fatalf("stack restore: %+v", d)
	}
	calls, _ = os.ReadFile(filepath.Join(state, "calls.log"))
	if !strings.Contains(string(calls), "label=com.docker.compose.project=webapp") ||
		!strings.Contains(string(calls), "compose -p webapp --project-directory /srv/fixture/stacks/webapp -f /srv/fixture/stacks/webapp/compose.yml -f /srv/fixture/stacks/webapp/compose.override.yml up -d") ||
		strings.Contains(string(calls), "label=com.docker.compose.project=queue") {
		t.Errorf("stack restore calls:\n%s", calls)
	}
	if _, err := eng.StartRestore(ctx, actor, engine.RestoreRequest{RestorePointID: rps[0].ID, Scope: "stacks", Stacks: []string{"nope"},
		PathMode: "original", Confirm: true}, "restore"); err == nil {
		t.Error("unknown stack accepted")
	}
	// The same stack as a download: a ZIP with the original structure.
	var paths []string
	for _, it := range stacks[0].Parts {
		paths = append(paths, it.Path)
	}
	x, err := eng.CreateExport(ctx, actor, rps[0].ID, "zip", paths)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if x, _ = eng.GetExport(ctx, x.ID); x.Status != "running" {
			break
		}
	}
	if x.Status != "ready" {
		t.Fatalf("stack export: %+v", x)
	}
	zr, err := zip.OpenReader(eng.ExportFile(x))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	zr.Close()
	if !names["rootfs/srv/fixture/stacks/webapp/compose.yml"] {
		t.Errorf("zip layout: %v", names)
	}

	// After the successful run the added part is no longer reported as new.
	known := eng.Store().LastStackParts(ctx, saved.Job.ID)
	for _, d := range docker.DetectDrift(j, scan) {
		if d.Code == "stack_part_new" && strings.Contains(d.Path, "php.ini") && !known[docker.StackPartName(d)] {
			t.Errorf("backed-up stack part still new: %+v (known %v)", d, known)
		}
	}
}
