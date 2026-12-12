package remote

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDocker prepares the scripted Docker CLI of tests/fixtures.
func fakeDocker(t *testing.T) (bin, state string) {
	t.Helper()
	fixtures, _ := filepath.Abs("../../tests/fixtures/fake-docker")
	state = t.TempDir()
	if out, err := exec.Command("sh", filepath.Join(fixtures, "setup.sh"), state).CombinedOutput(); err != nil {
		t.Skipf("fake docker setup failed (needs write access to /srv): %v %s", err, out)
	}
	t.Setenv("FAKE_DOCKER_DIR", state)
	t.Cleanup(func() { os.RemoveAll("/srv/fixture") })
	return filepath.Join(fixtures, "docker"), state
}

func TestDockerScan(t *testing.T) {
	env, out := testEnv(t, 0)
	env.DockerBin, _ = fakeDocker(t)
	if AdminMain([]string{"docker-scan", "--root", "/srv/fixture"}, env) != 0 {
		t.Fatalf("scan: %s", out)
	}
	raw := out.String()
	if strings.Contains(raw, "must-never-leak") || strings.Contains(raw, "secret-root") || strings.Contains(raw, "s3cret") {
		t.Fatal("environment values or secret contents leaked into the scan")
	}
	var scan DockerScan
	response(t, out).Decode(&scan)
	if !scan.Available || scan.Version != "27.1.0" || len(scan.Containers) != 5 || len(scan.Volumes) != 7 || len(scan.Projects) != 2 {
		t.Fatalf("scan: %+v", scan)
	}
	var app DockerContainer
	for _, c := range scan.Containers {
		if c.Name == "webapp-app" {
			app = c
		}
	}
	if app.Name != "webapp-app" || app.Project != "webapp" || app.Service != "app" || len(app.Mounts) != 3 ||
		app.ConfigFiles[1] != "/srv/fixture/stacks/webapp/compose.override.yml" {
		t.Fatalf("container: %+v", app)
	}
	if _, ok := app.Labels["org.opencontainers.image.version"]; ok {
		t.Error("non-compose labels must not be kept")
	}
	var p ComposeInfo
	for _, x := range scan.Projects {
		if x.Project == "webapp" {
			p = x
		}
	}
	want := map[string][]string{
		"env":     {"/srv/fixture/stacks/webapp/.env", "/srv/fixture/stacks/webapp/app.env", "/srv/fixture/stacks/webapp/db.env"},
		"secrets": {"/srv/fixture/secrets/webapp/db_password"},
		"configs": {"/srv/fixture/configs/webapp/php.ini"},
	}
	for k, got := range map[string][]string{"env": p.EnvFiles, "secrets": p.Secrets, "configs": p.Configs} {
		if strings.Join(got, ",") != strings.Join(want[k], ",") {
			t.Errorf("%s: %v", k, got)
		}
	}
	if len(p.BuildContexts) != 1 || p.BuildContexts[0].Context != "/srv/fixture/build/webapp" || len(p.ProfilePaths) != 3 {
		t.Errorf("build/profile: %+v %+v", p.BuildContexts, p.ProfilePaths)
	}
	var anon, orphan *DockerVolume
	for i, v := range scan.Volumes {
		switch v.Name {
		case "orphan_data":
			orphan = &scan.Volumes[i]
		default:
			if v.Anonymous {
				anon = &scan.Volumes[i]
			}
		}
	}
	if anon == nil || len(anon.UsedBy) != 1 || orphan == nil || len(orphan.UsedBy) != 0 {
		t.Errorf("volume classification wrong")
	}
	// Invalid arguments.
	if AdminMain([]string{"docker-scan", "--root", "docker"}, env) != 2 {
		t.Error("relative root accepted")
	}
	response(t, out)
	if AdminMain([]string{"compose-analyze", "--file", "/srv/fixture/stacks/webapp/compose.yml", "--root", "/srv/fixture"}, env) != 0 {
		t.Fatalf("analyze: %s", out)
	}
	var info ComposeInfo
	response(t, out).Decode(&info)
	if info.Project != "webapp" || len(info.Secrets) != 1 {
		t.Errorf("analyze: %+v", info)
	}
}

func TestDockerUnavailable(t *testing.T) {
	env, out := testEnv(t, 0)
	env.DockerBin = "/nonexistent/docker"
	AdminMain([]string{"docker-scan", "--root", "/srv/stacks"}, env)
	var scan DockerScan
	if err := response(t, out).Decode(&scan); err != nil || scan.Available || scan.Error == "" {
		t.Fatalf("unavailable docker: %v %+v", err, scan)
	}
}

func planWith(job string, data string, c *Consistency) Plan {
	return Plan{SchemaVersion: 2, JobID: job, Name: "t", Hashing: "balanced", Compression: "fast", Consistency: c,
		Sources: []PlanSource{{SourceID: "0192f0a2-0000-7000-8000-0000000000d1", Type: "filesystem", Path: data, Recursive: true,
			Critical: true, MissingPolicy: "fail"}}}
}

func TestConsistencyStopContainers(t *testing.T) {
	env, out := testEnv(t, 0)
	bin, state := fakeDocker(t)
	env.DockerBin = bin
	id := testIdentity
	job := "0192f0a2-0000-7000-8000-0000000000d0"
	ph := installPlan(t, env, out, planWith(job, "/srv/fixture/docker-data/volumes", &Consistency{Mode: "stop_compose", Project: "webapp"}))
	st, _ := runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000e1", ph, id)
	if st.StoppedContainers != 2 || st.StartedContainers != 2 {
		t.Fatalf("stop/start: %+v", st)
	}
	calls, _ := os.ReadFile(filepath.Join(state, "calls.log"))
	log := string(calls)
	if strings.Count(log, "stop --time 120") != 2 || strings.Count(log, "\nstart ") != 2 ||
		strings.Index(log, "stop") > strings.Index(log, "start") {
		t.Fatalf("docker calls:\n%s", log)
	}
	table, _ := os.ReadFile(filepath.Join(state, "containers.tab"))
	if strings.Count(string(table), "running") != 4 {
		t.Fatalf("containers not running again: %s", table)
	}
	// Named containers; failure during stop restarts what was stopped.
	RunnerMain([]string{"commit", "--run", "0192f0a2-0000-7000-8000-0000000000e1"}, env)
	out.Reset()
	os.WriteFile(filepath.Join(state, "fail-stop"), nil, 0o600)
	ph = installPlan(t, env, out, planWith(job, "/srv/fixture/docker-data/volumes", &Consistency{Mode: "stop_containers", Containers: []string{"webapp-db"}}))
	RunnerMain([]string{"run", "--job", job, "--run", "0192f0a2-0000-7000-8000-0000000000e2", "--recipient", id.Recipient().String(), "--plan", ph}, env)
	if r := response(t, out); r.Error == nil || r.Error.Code != CodeContainerStop {
		t.Fatalf("stop failure: %+v", r)
	}
	os.Remove(filepath.Join(state, "fail-stop"))
	// Crash recovery: a stale record of stopped containers is replayed.
	pend := filepath.Join(env.jobState(job), "pending", "0192f0a2-0000-7000-8000-0000000000e3")
	os.MkdirAll(pend, 0o700)
	os.WriteFile(filepath.Join(pend, stoppedFile), []byte(`["cccccccccccc0000000000000000000000000000000000000000000000000003"]`), 0o600)
	runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000e4", ph, id)
	table, _ = os.ReadFile(filepath.Join(state, "containers.tab"))
	if !strings.Contains(string(table), "standalone-web\t\trunning") {
		t.Fatalf("stale stopped container not restarted: %s", table)
	}
}

func TestConsistencyHooks(t *testing.T) {
	env, out := testEnv(t, 0)
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o755)
	marker := filepath.Join(dir, "post-ran")
	id := testIdentity
	job := "0192f0a2-0000-7000-8000-0000000000f0"
	// The pre hook creates a dump that ends up in the backup.
	c := &Consistency{Mode: "hook", PreCommand: "echo dump > " + data + "/dump.sql", PostCommand: "rm " + data + "/dump.sql && touch " + marker, HookTimeoutSec: 30}
	ph := installPlan(t, env, out, planWith(job, data, c))
	_, pkg := runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000f1", ph, id)
	if _, ok := pkg.manifest[filepath.Join(data, "dump.sql")]; !ok {
		t.Fatal("dump created by the pre hook is missing")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("post hook did not run")
	}
	RunnerMain([]string{"commit", "--run", "0192f0a2-0000-7000-8000-0000000000f1"}, env)
	out.Reset()
	// A failing pre hook fails the run but the post hook still runs.
	os.Remove(marker)
	c.PreCommand = "exit 3"
	c.PostCommand = "rm -f " + data + "/dump.sql; touch " + marker
	ph = installPlan(t, env, out, planWith(job, data, c))
	RunnerMain([]string{"run", "--job", job, "--run", "0192f0a2-0000-7000-8000-0000000000f2", "--recipient", id.Recipient().String(), "--plan", ph}, env)
	r := response(t, out)
	if r.Error == nil || r.Error.Code != CodeHookFailed || !strings.Contains(r.Error.Message, "exit code 3") {
		t.Fatalf("pre hook failure: %+v", r)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("post hook must also run after a failed pre hook")
	}
	// Plans with consistency need schema 2; invalid settings are refused.
	for _, bad := range []*Consistency{{Mode: "stop_containers"}, {Mode: "stop_compose", Project: "Bad Name"}, {Mode: "hook"}, {Mode: "x"},
		{Mode: "stop_containers", Containers: []string{"a;rm -rf /"}}} {
		p := planWith(job, data, bad)
		if p.Validate() == nil {
			t.Errorf("invalid consistency accepted: %+v", bad)
		}
	}
	p := planWith(job, data, &Consistency{Mode: "live"})
	p.SchemaVersion = 1
	if p.Validate() == nil {
		t.Error("schema 1 with consistency accepted")
	}
}

func TestArtifactsAndPriority(t *testing.T) {
	env, out := testEnv(t, 0)
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o755)
	os.WriteFile(filepath.Join(data, "a.txt"), []byte("a"), 0o644)
	dump := filepath.Join(dir, "dumps", "db.sql")
	id := testIdentity
	job := "0192f0a2-0000-7000-8000-0000000000a0"
	plan := planWith(job, data, nil)
	plan.Priority = "low"
	plan.Artifacts = []PlanArtifact{
		{ArtifactID: "0192f0a2-0000-7000-8000-0000000000a1", Name: "db", Command: "echo 'CREATE TABLE x;' > " + dump,
			OutputPath: dump, CleanupCommand: "rm -f " + dump, Critical: true, TimeoutSec: 30},
		{ArtifactID: "0192f0a2-0000-7000-8000-0000000000a2", Name: "optional", Command: "exit 4",
			OutputPath: filepath.Join(dir, "dumps", "none"), Critical: false, TimeoutSec: 30},
	}
	ph := installPlan(t, env, out, plan)
	st, pkg := runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000a9", ph, id)
	if e, ok := pkg.manifest[dump]; !ok || e.SourceID != "0192f0a2-0000-7000-8000-0000000000a1" {
		t.Fatalf("artifact not in manifest: %v", pkg.manifest)
	}
	if _, err := os.Stat(dump); err == nil {
		t.Fatal("artifact not cleaned up")
	}
	if len(st.Warnings) == 0 || !strings.Contains(strings.Join(st.Warnings, " "), "optional") {
		t.Fatalf("optional artifact failure not reported: %v", st.Warnings)
	}
	if len(st.Events) != 1 || st.Events[0].Code != "artifact_created" || st.Events[0].Name != "db" {
		t.Fatalf("events: %+v", st.Events)
	}
	RunnerMain([]string{"commit", "--run", "0192f0a2-0000-7000-8000-0000000000a9"}, env)
	out.Reset()
	// A failing critical artifact fails the run; its cleanup still runs.
	marker := filepath.Join(dir, "cleaned")
	plan.Artifacts = plan.Artifacts[:1]
	plan.Artifacts[0].Command = "exit 7"
	plan.Artifacts[0].CleanupCommand = "touch " + marker
	ph = installPlan(t, env, out, plan)
	RunnerMain([]string{"run", "--job", job, "--run", "0192f0a2-0000-7000-8000-0000000000aa", "--recipient", id.Recipient().String(), "--plan", ph}, env)
	if r := response(t, out); r.Error == nil || r.Error.Code != CodeArtifactFailed {
		t.Fatalf("critical artifact: %+v", r)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("cleanup did not run after a failed artifact")
	}
	out.Reset()
	// A command before/after without output (schema 4): it runs, nothing
	// extra is backed up, the after-command runs too.
	before, after := filepath.Join(dir, "frozen"), filepath.Join(dir, "thawed")
	plan.SchemaVersion = 4
	plan.Artifacts = []PlanArtifact{{ArtifactID: "0192f0a2-0000-7000-8000-0000000000a3", Name: "freeze", Scope: "stack:queue",
		Command: "touch " + before, CleanupCommand: "touch " + after, Critical: true, TimeoutSec: 30}}
	ph = installPlan(t, env, out, plan)
	st, _ = runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000ab", ph, id)
	if len(st.Events) != 1 || st.Events[0].Code != "command_run" {
		t.Fatalf("command events: %+v", st.Events)
	}
	for _, f := range []string{before, after} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("command did not run: %s", f)
		}
	}
	// Older schemas refuse commands without output.
	plan.SchemaVersion = 3
	if plan.Validate() == nil {
		t.Error("schema 3 plan with a command without output accepted")
	}
	// Validation.
	bad := planWith(job, data, nil)
	bad.Artifacts = []PlanArtifact{{ArtifactID: "x", Name: "n", Command: "c", OutputPath: "/proc/x", TimeoutSec: 1}}
	if bad.Validate() == nil {
		t.Error("invalid artifact accepted")
	}
	bad = planWith(job, data, nil)
	bad.SchemaVersion, bad.Priority = 1, "low"
	if bad.Validate() == nil {
		t.Error("priority with schema 1 accepted")
	}
}

// Different behavior per stack: one compose project stopped completely,
// one standalone container stopped, commands before and after.
func TestConsistencyPerStack(t *testing.T) {
	env, out := testEnv(t, 0)
	bin, state := fakeDocker(t)
	env.DockerBin = bin
	dir := t.TempDir()
	marker := filepath.Join(dir, "order")
	id := testIdentity
	job := "0192f0a2-0000-7000-8000-0000000000f0"
	// webapp: whole stack; queue: only worker (redis keeps running);
	// standalone-web: stopped if running.
	c := &Consistency{Mode: "stacks", Stacks: []StackRule{
		{Project: "webapp", Mode: "stop_compose"},
		{Project: "queue", Mode: "stop_containers", Containers: []string{"queue-worker"}},
		{Project: "", Mode: "stop_containers", Containers: []string{"standalone-web"}},
	}, PreCommand: "echo pre >> " + marker, PostCommand: "echo post >> " + marker, HookTimeoutSec: 30}
	p := planWith(job, "/srv/fixture/docker-data/volumes", c)
	if p.Validate() == nil {
		t.Fatal("per-stack rules accepted with plan schema 2")
	}
	p.SchemaVersion = 3
	ph := installPlan(t, env, out, p)
	st, _ := runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000f1", ph, id)
	// standalone-web is not running in the fixture: only running
	// containers are stopped (and started again).
	if st.StoppedContainers != 3 || st.StartedContainers != 3 {
		t.Fatalf("stop/start: %+v", st)
	}
	calls, _ := os.ReadFile(filepath.Join(state, "calls.log"))
	if !strings.Contains(string(calls), "name=^/standalone-web$") || !strings.Contains(string(calls), "stop --time 120 dddd") ||
		strings.Contains(string(calls), "stop --time 120 eeee") {
		t.Fatalf("per-stack rules not applied:\n%s", calls)
	}
	if b, _ := os.ReadFile(marker); string(b) != "pre\npost\n" {
		t.Fatalf("hooks: %q", b)
	}
	table, _ := os.ReadFile(filepath.Join(state, "containers.tab"))
	if strings.Count(string(table), "running") != 4 {
		t.Fatalf("containers not started again: %s", table)
	}
	// Validation of rules.
	for _, bad := range []Consistency{
		{Mode: "stacks", Stacks: []StackRule{{Project: "", Mode: "stop_compose"}}},
		{Mode: "stacks", Stacks: []StackRule{{Project: "a", Mode: "stop_compose"}, {Project: "a", Mode: "live"}}},
		{Mode: "stacks", Stacks: []StackRule{{Project: "a", Mode: "stop_containers"}}},
		{Mode: "stacks", Stacks: []StackRule{{Project: "Bad Name", Mode: "stop_compose"}}},
	} {
		if bad.Validate() == nil {
			t.Errorf("invalid rules accepted: %+v", bad)
		}
	}
}
