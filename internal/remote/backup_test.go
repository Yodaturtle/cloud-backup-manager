package remote

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

type pkgContent struct {
	info     PackageInfo
	manifest map[string]Entry
	payload  map[string][]byte
}

func openPackage(t *testing.T, data []byte, id *age.X25519Identity) pkgContent {
	t.Helper()
	ar, err := age.Decrypt(bytes.NewReader(data), id)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zstd.NewReader(ar)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	c := pkgContent{manifest: map[string]Entry{}, payload: map[string][]byte{}}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		switch {
		case h.Name == "run.json":
			json.Unmarshal(b, &c.info)
		case h.Name == "manifest.jsonl":
			for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				var e Entry
				json.Unmarshal([]byte(line), &e)
				c.manifest[e.Path] = e
			}
		case strings.HasPrefix(h.Name, "payload/"):
			c.payload[strings.TrimPrefix(h.Name, "payload/")] = b
		}
	}
	return c
}

// testIdentity is the transport identity pinned by installPlan; runs must
// name its recipient.
var testIdentity, _ = age.GenerateX25519Identity()

func installPlan(t *testing.T, env Env, out *bytes.Buffer, plan Plan) string {
	t.Helper()
	raw, _ := json.Marshal(plan)
	def := map[string]any{"format": 1, "job_id": plan.JobID, "revision": 1, "plan_hash": sha256Hex(raw),
		"recipient": testIdentity.Recipient().String(), "plan": json.RawMessage(raw)}
	p := writeJob(t, env, "plan", def)
	if AdminMain([]string{"install-job", "--file", p}, env) != 0 {
		t.Fatalf("install: %s", out)
	}
	out.Reset()
	return sha256Hex(raw)
}

func runOnce(t *testing.T, env Env, out *bytes.Buffer, job, run, planHash string, id *age.X25519Identity, extra ...string) (*RunStatus, pkgContent) {
	t.Helper()
	args := []string{"run", "--job", job, "--run", run, "--recipient", id.Recipient().String(), "--plan", planHash}
	if len(extra) > 0 {
		args = append([]string{"run-full"}, append(args[1:], extra...)...)
	}
	code := RunnerMain(args, env)
	r := response(t, out)
	if code != 0 {
		t.Fatalf("run failed: %+v", r.Error)
	}
	var st RunStatus
	r.Decode(&st)
	var buf bytes.Buffer
	env.Stdout = &buf
	if RunnerMain([]string{"fetch", "--run", run, "--offset", "0"}, env) != 0 {
		t.Fatalf("fetch failed: %s", out)
	}
	if sha256Hex(buf.Bytes()) != st.PackageSHA256 || int64(buf.Len()) != st.PackageBytes {
		t.Fatal("package checksum or size mismatch")
	}
	return &st, openPackage(t, buf.Bytes(), id)
}

func TestBackupRunFullAndIncremental(t *testing.T) {
	env, out := testEnv(t, 0)
	data := t.TempDir()
	os.MkdirAll(filepath.Join(data, "app", "cache"), 0o755)
	os.WriteFile(filepath.Join(data, "app", "config.yml"), []byte("a: 1\n"), 0o640)
	os.WriteFile(filepath.Join(data, "app", "big.bin"), bytes.Repeat([]byte("x"), 300000), 0o600)
	os.WriteFile(filepath.Join(data, "app", "copy.bin"), bytes.Repeat([]byte("x"), 300000), 0o600) // same content
	os.WriteFile(filepath.Join(data, "app", "cache", "tmp.dat"), []byte("cache"), 0o600)
	os.WriteFile(filepath.Join(data, "app", "old.tmp"), []byte("tmp"), 0o600)
	os.Symlink("config.yml", filepath.Join(data, "app", "link"))
	os.Link(filepath.Join(data, "app", "config.yml"), filepath.Join(data, "app", "hard.yml"))

	job := "0192f0a2-0000-7000-8000-00000000000a"
	src := "0192f0a2-0000-7000-8000-0000000000b1"
	plan := Plan{SchemaVersion: 1, JobID: job, Name: "t", Hashing: "balanced", Compression: "fast", Sources: []PlanSource{
		{SourceID: src, Type: "filesystem", Path: filepath.Join(data, "app"), Recursive: true, Critical: true, MissingPolicy: "fail",
			Excludes: []string{"*.tmp", "cache/**"}},
		// Overlapping source: covered paths are stored once.
		{SourceID: "0192f0a2-0000-7000-8000-0000000000b2", Type: "filesystem", Path: filepath.Join(data, "app", "config.yml"),
			Critical: true, MissingPolicy: "fail"},
	}}
	ph := installPlan(t, env, out, plan)
	id := testIdentity

	run1 := "0192f0a2-0000-7000-8000-000000000101"
	st, pkg := runOnce(t, env, out, job, run1, ph, id)
	if st.TransferType != "full" || st.Status != RunReady {
		t.Fatalf("status %+v", st)
	}
	for _, p := range []string{"app", "app/config.yml", "app/big.bin", "app/copy.bin", "app/link", "app/hard.yml", "app/cache"} {
		if _, ok := pkg.manifest[filepath.Join(data, p)]; !ok {
			t.Errorf("missing manifest entry %s", p)
		}
	}
	for _, p := range []string{"app/old.tmp", "app/cache/tmp.dat"} {
		if _, ok := pkg.manifest[filepath.Join(data, p)]; ok {
			t.Errorf("excluded %s in manifest", p)
		}
	}
	if pkg.manifest[filepath.Join(data, "app/link")].Link != "config.yml" || pkg.manifest[filepath.Join(data, "app/config.yml")].SourceID != src {
		t.Error("symlink or overlapping source handled wrongly")
	}
	if cfg := pkg.manifest[filepath.Join(data, "app/config.yml")]; cfg.Mode != 0o640 || cfg.Hardlink == "" {
		t.Errorf("metadata: %+v", cfg)
	}
	if len(pkg.payload) != 2 { // config.yml and x-content (deduplicated)
		t.Errorf("payload objects: %d", len(pkg.payload))
	}
	for h, b := range pkg.payload {
		if sha256Hex(b) != h {
			t.Error("payload hash mismatch")
		}
	}

	// A second run before commit compares against nothing new: still full.
	// Commit and change data for an incremental run.
	if RunnerMain([]string{"commit", "--run", run1}, env) != 0 {
		t.Fatalf("commit: %s", out)
	}
	out.Reset()
	if RunnerMain([]string{"commit", "--run", run1}, env) != 0 {
		t.Fatal("repeated commit must be idempotent")
	}
	out.Reset()
	os.WriteFile(filepath.Join(data, "app", "new.txt"), []byte("new"), 0o600)
	os.Remove(filepath.Join(data, "app", "copy.bin"))
	os.Rename(filepath.Join(data, "app", "big.bin"), filepath.Join(data, "app", "renamed.bin"))

	run2 := "0192f0a2-0000-7000-8000-000000000102"
	st, pkg = runOnce(t, env, out, job, run2, ph, id)
	if st.TransferType != "incremental" || pkg.info.BaseRunID != run1 {
		t.Fatalf("second run: %+v base %s", st, pkg.info.BaseRunID)
	}
	if len(pkg.payload) != 1 || pkg.payload[sha256Hex([]byte("new"))] == nil {
		t.Errorf("incremental payload must only contain new content, got %d objects", len(pkg.payload))
	}
	if st.DeletedFiles != 2 { // copy.bin and big.bin (renamed)
		t.Errorf("deleted files: %d", st.DeletedFiles)
	}
	if _, ok := pkg.manifest[filepath.Join(data, "app/renamed.bin")]; !ok {
		t.Error("renamed file missing in complete manifest")
	}

	// Without commit the next run is again based on run1 (two-phase commit).
	if RunnerMain([]string{"cleanup", "--run", run2}, env) != 0 {
		t.Fatalf("cleanup: %s", out)
	}
	out.Reset()
	run3 := "0192f0a2-0000-7000-8000-000000000103"
	_, pkg = runOnce(t, env, out, job, run3, ph, id)
	if pkg.info.BaseRunID != run1 || len(pkg.payload) != 1 {
		t.Errorf("run after discarded run must still be based on the committed state")
	}
	// Status and unknown runs.
	RunnerMain([]string{"status", "--run", run3}, env)
	var s3 RunStatus
	if err := response(t, out).Decode(&s3); err != nil || s3.Status != RunReady {
		t.Errorf("status: %v %+v", err, s3)
	}
	if RunnerMain([]string{"commit", "--run", "0192f0a2-0000-7000-8000-0000000001ff"}, env) != 1 {
		t.Error("commit of unknown run must fail")
	}
	out.Reset()
	// Fetch with offset returns the tail.
	var tail bytes.Buffer
	env2 := env
	env2.Stdout = &tail
	RunnerMain([]string{"fetch", "--run", run3, "--offset", "10"}, env2)
	var full bytes.Buffer
	env2.Stdout = &full
	RunnerMain([]string{"fetch", "--run", run3, "--offset", "0"}, env2)
	if !bytes.Equal(full.Bytes()[10:], tail.Bytes()) {
		t.Error("offset fetch returned wrong bytes")
	}
}

func TestBackupMissingSourceAndLock(t *testing.T) {
	env, out := testEnv(t, 0)
	job := "0192f0a2-0000-7000-8000-00000000000c"
	plan := Plan{SchemaVersion: 1, JobID: job, Name: "t", Hashing: "strict", Compression: "balanced", Sources: []PlanSource{
		{SourceID: "0192f0a2-0000-7000-8000-0000000000c1", Type: "filesystem", Path: "/nonexistent/cbm-test", Recursive: true, Critical: true, MissingPolicy: "fail"},
	}}
	ph := installPlan(t, env, out, plan)
	id := testIdentity
	RunnerMain([]string{"run", "--job", job, "--run", "0192f0a2-0000-7000-8000-000000000201", "--recipient", id.Recipient().String(), "--plan", ph}, env)
	if r := response(t, out); r.Error == nil || r.Error.Code != CodeSourceMissing {
		t.Fatalf("missing source: %+v", r)
	}
	// Status of the failed run is available.
	RunnerMain([]string{"status", "--run", "0192f0a2-0000-7000-8000-000000000201"}, env)
	var st RunStatus
	response(t, out).Decode(&st)
	if st.Status != RunFailed || st.ErrorCode != CodeSourceMissing {
		t.Errorf("status: %+v", st)
	}
	// A live lock blocks, a stale one is removed.
	lockFile := filepath.Join(env.jobState(job), "lock")
	os.WriteFile(lockFile, []byte(strconv.Itoa(os.Getpid())+" x\n"), 0o600) // this (live) test process
	if _, err := env.lock(job, "r"); err == nil {
		t.Error("lock of a live process must block")
	}
	os.WriteFile(lockFile, []byte("999999999 x\n"), 0o600)
	unlock, err := env.lock(job, "r")
	if err != nil {
		t.Fatalf("stale lock not removed: %v", err)
	}
	unlock()
}

func TestExcludePatterns(t *testing.T) {
	cases := []struct {
		pattern, rel string
		match        bool
	}{
		{"*.tmp", "a.tmp", true}, {"*.tmp", "dir/a.tmp", true}, {"*.tmp", "a.tmpx", false},
		{"cache/**", "cache/x/y", true}, {"cache/**", "other/cache/x", false},
		{"logs/*.old", "logs/a.old", true}, {"logs/*.old", "logs/sub/a.old", false},
		{"node_modules", "web/node_modules/x", true},
	}
	for _, c := range cases {
		re, err := compileExclude(c.pattern)
		if err != nil || re.MatchString(c.rel) != c.match {
			t.Errorf("%s vs %s: want %v", c.pattern, c.rel, c.match)
		}
	}
	for _, p := range []string{"/proc", "/sys/x", "/var/lib/cloud-backup-manager/staging", "relative", "/a/../b"} {
		if ValidSourcePath(p) == nil {
			t.Errorf("%s accepted as source", p)
		}
	}
}

func TestFullBaseline(t *testing.T) {
	env, out := testEnv(t, 0)
	data := t.TempDir()
	f := filepath.Join(data, "db.bin")
	os.WriteFile(f, []byte("AAAA"), 0o600)
	os.WriteFile(filepath.Join(data, "other.txt"), []byte("other"), 0o600)
	id := testIdentity
	job := "0192f0a2-0000-7000-8000-0000000000c0"
	ph := installPlan(t, env, out, planWith(job, data, nil))
	runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000c1", ph, id)
	RunnerMain([]string{"commit", "--run", "0192f0a2-0000-7000-8000-0000000000c1"}, env)
	out.Reset()
	// Same size and mtime, different content: invisible to balanced mode.
	st0, _ := os.Stat(f)
	os.WriteFile(f, []byte("BBBB"), 0o600)
	os.Chtimes(f, st0.ModTime(), st0.ModTime())
	st, _ := runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000c2", ph, id)
	if st.ChangedFiles != 0 {
		t.Fatalf("balanced run should not notice: %+v", st)
	}
	RunnerMain([]string{"cleanup", "--run", "0192f0a2-0000-7000-8000-0000000000c2"}, env)
	out.Reset()
	st, pkg := runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000c3", ph, id, "--transfer", "changed")
	if st.ChangedFiles != 1 || len(pkg.payload) != 1 {
		t.Fatalf("rehash: %+v objects=%d", st, len(pkg.payload))
	}
	RunnerMain([]string{"cleanup", "--run", "0192f0a2-0000-7000-8000-0000000000c3"}, env)
	out.Reset()
	st, pkg = runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000c4", ph, id, "--transfer", "all")
	if st.TransferType != "full" || len(pkg.payload) != 2 {
		t.Fatalf("full transfer: %+v objects=%d", st, len(pkg.payload))
	}
}
