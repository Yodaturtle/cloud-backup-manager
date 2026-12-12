package remote

import (
	"bytes"
	"encoding/json"
	"filippo.io/age"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testEnv(t *testing.T, euid int) (Env, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	for p, mode := range map[string]os.FileMode{InstallDir: 0o755, ConfigDir: 0o700, ConfigDir + "/jobs": 0o700,
		StateDir: 0o700, StateDir + "/jobs": 0o700, StateDir + "/staging": 0o700} {
		if err := os.MkdirAll(filepath.Join(root, p), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(filepath.Join(root, p), mode)
	}
	os.WriteFile(filepath.Join(root, RunnerPath), []byte("x"), 0o755)
	os.WriteFile(filepath.Join(root, AdminPath), []byte("x"), 0o700)
	out := &bytes.Buffer{}
	return Env{Root: root, Geteuid: func() int { return euid }, Stdout: out, Stderr: out, Version: "9.9.9", Protocol: 1}, out
}

func response(t *testing.T, out *bytes.Buffer) *Response {
	t.Helper()
	r, err := ParseResponse(out.Bytes())
	if err != nil {
		t.Fatalf("no response in %q", out.String())
	}
	out.Reset()
	return r
}

func TestRunnerArgumentValidation(t *testing.T) {
	env, out := testEnv(t, 0)
	id := "0192f0a2-0000-7000-8000-000000000001"
	ident, _ := age.GenerateX25519Identity()
	rc := ident.Recipient().String()
	h := strings.Repeat("a", 64)
	cases := map[string]int{
		"":                           2,
		"shell":                      2,
		"version extra":              2,
		"run --job " + id:            2, // missing --run
		"run --job ../x --run " + id: 2,
		"run --job " + strings.ToUpper(id) + " --run " + id: 2, // only canonical lower-case UUIDs
		"status --run " + id + " --run " + id:               2,
		"status --run":                                      2,
		"status " + id:                                      2,
		"status --run " + id + " --command id":              2,
		"status --run " + id:                                1, // unknown run
		"run --job " + id + " --run " + id:                  2, // recipient and plan missing
		"run --job " + id + " --run " + id + " --recipient " + rc + " --plan " + h:    1, // job not installed
		"run --job " + id + " --run " + id + " --recipient /etc/passwd --plan " + h:   2,
		"run --job " + id + " --run " + id + " --recipient " + rc + " --plan ../../x": 2,
		"fetch --run " + id + " --offset -1":                                          2,
		"version":                                                                     0,
	}
	for args, want := range cases {
		code := RunnerMain(strings.Fields(args), env)
		r := response(t, out)
		if code != want {
			t.Errorf("%q: exit %d, want %d (%+v)", args, code, want, r.Error)
		}
	}
}

func TestRunnerRequiresRoot(t *testing.T) {
	env, out := testEnv(t, 1000)
	if RunnerMain([]string{"health"}, env) != 1 || response(t, out).Error.Code != CodeNotRoot {
		t.Fatal("health must require root")
	}
	if RunnerMain([]string{"version"}, env) != 0 {
		t.Fatal("version must work without root")
	}
	if AdminMain([]string{"list-jobs"}, env) != 1 || response(t, out).Error.Code != CodeNotRoot {
		t.Fatal("admin must require root")
	}
}

func TestRunnerHealthAndSelftest(t *testing.T) {
	env, out := testEnv(t, 0)
	if RunnerMain([]string{"health"}, env) != 0 {
		t.Fatalf("health: %s", out)
	}
	var h HealthInfo
	if err := response(t, out).Decode(&h); err != nil || h.Status == "error" {
		t.Fatalf("health %v %+v", err, h)
	}
	os.Chmod(filepath.Join(env.Root, ConfigDir), 0o755)
	RunnerMain([]string{"health"}, env)
	response(t, out).Decode(&h)
	if h.Status != "error" {
		t.Fatal("wrong permissions not detected")
	}
	RunnerMain([]string{"selftest"}, env)
	var st SelfTestInfo
	if err := response(t, out).Decode(&st); err != nil || len(st.Payload) != SelfTestBytes || sha256Hex(st.Payload) != st.SHA256 {
		t.Fatalf("selftest: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(env.Root, StateDir, "staging")); len(entries) != 0 {
		t.Fatal("probe files left behind")
	}
}

func writeJob(t *testing.T, env Env, name string, def map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(def)
	p := filepath.Join(StateDir, "staging", name)
	os.WriteFile(filepath.Join(env.Root, p), b, 0o600)
	return p
}

func TestAdminInstallJob(t *testing.T) {
	env, out := testEnv(t, 0)
	id := "0192f0a2-0000-7000-8000-00000000000a"
	plan := json.RawMessage(`{"sources":["/srv"]}`)
	pinned, _ := age.GenerateX25519Identity()
	good := map[string]any{"format": 1, "job_id": id, "revision": 3, "plan_hash": sha256Hex(plan),
		"recipient": pinned.Recipient().String(), "plan": plan}
	p := writeJob(t, env, "job1", good)
	if AdminMain([]string{"install-job", "--file", p}, env) != 0 {
		t.Fatalf("install: %s", out)
	}
	response(t, out)
	st, err := os.Stat(filepath.Join(env.Root, ConfigDir, "jobs", id+".json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("job file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.Root, p)); err == nil {
		t.Fatal("staging file not removed")
	}
	// Runner finds the job now; a different plan hash is refused.
	ident, _ := age.GenerateX25519Identity()
	RunnerMain([]string{"run", "--job", id, "--run", id, "--recipient", ident.Recipient().String(), "--plan", strings.Repeat("b", 64)}, env)
	if r := response(t, out); r.Error.Code != CodePlanMismatch {
		t.Fatalf("runner: %+v", r.Error)
	}
	// The correct plan hash with a foreign recipient is refused: the normal
	// SSH user must not be able to obtain data encrypted to a key of their
	// own choice.
	RunnerMain([]string{"run", "--job", id, "--run", id, "--recipient", ident.Recipient().String(), "--plan", sha256Hex(plan)}, env)
	if r := response(t, out); r.Error == nil || r.Error.Code != CodeRecipientMismatch {
		t.Fatalf("foreign recipient accepted: %+v", r.Error)
	}

	bad := []map[string]any{
		{"format": 1, "job_id": id, "revision": 1, "plan_hash": sha256Hex(plan), "plan": plan}, // no recipient
		{"format": 1, "job_id": id, "revision": 1, "plan_hash": sha256Hex(plan), "recipient": "age1invalid", "plan": plan},
		{"format": 2, "job_id": id, "revision": 1, "plan_hash": sha256Hex(plan), "recipient": pinned.Recipient().String(), "plan": plan},
		{"format": 1, "job_id": "../x", "revision": 1, "plan_hash": sha256Hex(plan), "recipient": pinned.Recipient().String(), "plan": plan},
		{"format": 1, "job_id": id, "revision": 1, "plan_hash": strings.Repeat("0", 64), "recipient": pinned.Recipient().String(), "plan": plan},
		{"format": 1, "job_id": id, "revision": 1, "plan_hash": sha256Hex(plan), "recipient": pinned.Recipient().String(), "plan": plan, "extra": true},
	}
	for i, def := range bad {
		p := writeJob(t, env, "bad", def)
		if AdminMain([]string{"install-job", "--file", p}, env) == 0 {
			t.Errorf("bad definition %d accepted", i)
		}
		response(t, out)
	}
	// Files outside the staging directory are refused.
	outside := filepath.Join(ConfigDir, "x.json")
	os.WriteFile(filepath.Join(env.Root, outside), []byte("{}"), 0o600)
	for _, f := range []string{outside, StateDir + "/staging/../../../etc/x.json", "relative.json"} {
		if AdminMain([]string{"install-job", "--file", f}, env) == 0 {
			t.Errorf("%s accepted", f)
		}
		response(t, out)
	}
	AdminMain([]string{"list-jobs"}, env)
	var jobs struct{ Jobs []string }
	response(t, out).Decode(&jobs)
	if len(jobs.Jobs) != 1 || jobs.Jobs[0] != id {
		t.Fatalf("list: %v", jobs)
	}
	if AdminMain([]string{"remove-job", "--job", id}, env) != 0 {
		t.Fatal("remove failed")
	}
	response(t, out)
	if AdminMain([]string{"remove-job", "--job", id}, env) != 1 || response(t, out).Error.Code != CodeJobNotFound {
		t.Fatal("second removal must report missing job")
	}
}

func TestParseResponseIgnoresNoise(t *testing.T) {
	out := []byte("sudo: unable to resolve host x\n{\"ok\":true,\"command\":\"runner version\",\"version\":\"1\",\"protocol\":1,\"data\":{\"version\":\"1\",\"protocol\":1}}\n")
	r, err := ParseResponse(out)
	if err != nil || !r.OK {
		t.Fatal(err)
	}
	if _, err := ParseResponse([]byte("garbage")); err == nil {
		t.Fatal("garbage parsed")
	}
}

func TestAdminListDir(t *testing.T) {
	env, out := testEnv(t, 0)
	os.MkdirAll(filepath.Join(env.Root, "srv", "data"), 0o755)
	os.WriteFile(filepath.Join(env.Root, "srv", "a.txt"), []byte("abc"), 0o644)
	os.MkdirAll(filepath.Join(env.Root, "proc"), 0o755)
	if AdminMain([]string{"list-dir", "--path", "/srv"}, env) != 0 {
		t.Fatalf("list: %s", out)
	}
	var l DirListing
	response(t, out).Decode(&l)
	if l.Total != 2 || l.Entries[0].Name != "a.txt" || l.Entries[0].Size != 3 || l.Entries[1].Type != "dir" {
		t.Fatalf("listing: %+v", l)
	}
	AdminMain([]string{"list-dir", "--path", "/"}, env)
	response(t, out).Decode(&l)
	for _, e := range l.Entries {
		if e.Name == "proc" && !e.System {
			t.Error("/proc not marked as system")
		}
	}
	for _, bad := range []string{"srv", "/srv/../etc", "/srv/"} {
		if AdminMain([]string{"list-dir", "--path", bad}, env) != 2 {
			t.Errorf("%q accepted", bad)
		}
		response(t, out)
	}
}

func TestPreviewScan(t *testing.T) {
	env, out := testEnv(t, 0)
	data := t.TempDir()
	os.MkdirAll(filepath.Join(data, "sub", "cache"), 0o755)
	os.WriteFile(filepath.Join(data, "a.txt"), []byte("12345"), 0o644)
	os.WriteFile(filepath.Join(data, "sub", "b.log"), []byte("12"), 0o644)
	os.WriteFile(filepath.Join(data, "sub", "cache", "c.bin"), []byte("123"), 0o644)
	os.Symlink("a.txt", filepath.Join(data, "l"))
	plan := Plan{SchemaVersion: 1, JobID: "0192f0a2-0000-7000-8000-00000000000a", Name: "p", Hashing: "balanced", Compression: "fast",
		Sources: []PlanSource{{SourceID: "0192f0a2-0000-7000-8000-0000000000b1", Type: "filesystem", Path: data, Recursive: true,
			MissingPolicy: "fail", Excludes: []string{"sub/cache/**"}},
			{SourceID: "0192f0a2-0000-7000-8000-0000000000b2", Type: "filesystem", Path: "/nonexistent/x", MissingPolicy: "warn"}}}
	raw, _ := json.Marshal(plan)
	p := filepath.Join(StateDir, "staging", "preview.json")
	os.WriteFile(filepath.Join(env.Root, p), raw, 0o600)
	if AdminMain([]string{"preview-scan", "--file", p}, env) != 0 {
		t.Fatalf("preview: %s", out)
	}
	var pv PreviewScan
	response(t, out).Decode(&pv)
	if pv.Files != 2 || pv.Bytes != 7 || pv.Symlinks != 1 || !pv.Sources[1].Missing || pv.Sources[0].Files != 2 {
		t.Fatalf("preview: %+v", pv)
	}
}
