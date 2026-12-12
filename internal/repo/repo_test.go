package repo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"

	"cloudbackupmanager/internal/remote"
)

// helperEnv creates a helper layout below a temporary root.
func helperEnv(t *testing.T) (remote.Env, *bytes.Buffer) {
	root := t.TempDir()
	for _, p := range []string{remote.InstallDir, remote.ConfigDir + "/jobs", remote.StateDir + "/jobs", remote.StateDir + "/staging"} {
		os.MkdirAll(filepath.Join(root, p), 0o700)
	}
	out := &bytes.Buffer{}
	return remote.Env{Root: root, Geteuid: func() int { return 0 }, Stdout: out, Stderr: out, Version: "t", Protocol: 1}, out
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func makePackage(t *testing.T, env remote.Env, out *bytes.Buffer, job, run string, plan remote.Plan, id *age.X25519Identity) []byte {
	t.Helper()
	raw, _ := json.Marshal(plan)
	def, _ := json.Marshal(remote.JobDefinition{Format: 1, JobID: job, Revision: 1, PlanHash: sha(raw), Recipient: id.Recipient().String(), Plan: raw})
	os.WriteFile(filepath.Join(env.Root, remote.StateDir, "staging", "p"), def, 0o600)
	remote.AdminMain([]string{"install-job", "--file", remote.StateDir + "/staging/p"}, env)
	out.Reset()
	if remote.RunnerMain([]string{"run", "--job", job, "--run", run, "--recipient", id.Recipient().String(), "--plan", sha(raw)}, env) != 0 {
		t.Fatalf("run: %s", out)
	}
	out.Reset()
	var pkg bytes.Buffer
	e := env
	e.Stdout = &pkg
	remote.RunnerMain([]string{"fetch", "--run", run, "--offset", "0"}, e)
	return pkg.Bytes()
}

func TestIngestRetentionAndGC(t *testing.T) {
	env, out := helperEnv(t)
	data := t.TempDir()
	os.WriteFile(filepath.Join(data, "a.txt"), []byte("alpha"), 0o644)
	os.WriteFile(filepath.Join(data, "b.txt"), []byte("beta"), 0o644)
	job := "0192f0a2-0000-7000-8000-00000000000a"
	plan := remote.Plan{SchemaVersion: 1, JobID: job, Name: "t", Hashing: "balanced", Compression: "fast", Sources: []remote.PlanSource{
		{SourceID: "0192f0a2-0000-7000-8000-0000000000b1", Type: "filesystem", Path: data, Recursive: true, Critical: true, MissingPolicy: "fail"}}}
	id, _ := age.GenerateX25519Identity()
	r := New(t.TempDir())
	ctx := context.Background()

	run1, rp1 := "0192f0a2-0000-7000-8000-000000000101", "0192f0a2-0000-7000-8000-000000000201"
	pkg := makePackage(t, env, out, job, run1, plan, id)
	res, err := r.Ingest(ctx, job, rp1, run1, bytes.NewReader(pkg), id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 2 || res.NewObjects != 2 || res.Info.TransferType != "full" {
		t.Fatalf("ingest 1: %+v", res)
	}
	if !r.HasObject(job, sha([]byte("alpha"))) {
		t.Fatal("object missing")
	}
	remote.RunnerMain([]string{"commit", "--run", run1}, env)
	out.Reset()

	// Wrong identity and tampered data are rejected; nothing becomes visible.
	other, _ := age.GenerateX25519Identity()
	if _, err := r.Ingest(ctx, job, "0192f0a2-0000-7000-8000-0000000002ff", run1, bytes.NewReader(pkg), other); err == nil {
		t.Fatal("foreign identity accepted")
	}
	bad := append([]byte(nil), pkg...)
	bad[len(bad)/2] ^= 0xff
	if _, err := r.Ingest(ctx, job, "0192f0a2-0000-7000-8000-0000000002fe", run1, bytes.NewReader(bad), id); err == nil {
		t.Fatal("tampered package accepted")
	}
	if _, err := os.Stat(r.RestorePointDir(job, "0192f0a2-0000-7000-8000-0000000002fe")); err == nil {
		t.Fatal("failed ingest left a restore point")
	}

	os.WriteFile(filepath.Join(data, "b.txt"), []byte("beta v2"), 0o644)
	run2, rp2 := "0192f0a2-0000-7000-8000-000000000102", "0192f0a2-0000-7000-8000-000000000202"
	res, err = r.Ingest(ctx, job, rp2, run2, bytes.NewReader(makePackage(t, env, out, job, run2, plan, id)), id)
	if err != nil {
		t.Fatal(err)
	}
	if res.NewObjects != 1 || res.Info.TransferType != "incremental" || res.Files != 2 {
		t.Fatalf("ingest 2: %+v", res)
	}
	// Restore point 2 is complete: it references the unchanged a.txt too.
	db, _ := r.OpenManifest(job, rp2)
	var hash string
	db.QueryRow(`SELECT content_hash FROM entries WHERE path = ?`, filepath.Join(data, "a.txt")).Scan(&hash)
	db.Close()
	if hash != sha([]byte("alpha")) {
		t.Fatal("unchanged file missing in incremental restore point")
	}
	// Browsing, search and comparison work on the complete manifests.
	roots, err := r.Roots(ctx, job, rp2)
	if err != nil || len(roots.Entries) != 1 || roots.Entries[0].Path != data {
		t.Fatalf("roots: %v %+v", err, roots)
	}
	kids, err := r.Children(ctx, job, rp2, data, 100)
	if err != nil || len(kids.Entries) != 2 || kids.Entries[0].Name != "a.txt" {
		t.Fatalf("children: %v %+v", err, kids)
	}
	if found, _ := r.Search(ctx, job, rp2, "B.TXT", 10); len(found.Entries) != 1 {
		t.Fatal("search failed")
	}
	cmp, err := r.Compare(ctx, job, rp1, rp2, 100)
	if err != nil || cmp.Counts["changed"] != 1 || cmp.Counts["added"] != 0 || cmp.Changes[0].Path != filepath.Join(data, "b.txt") {
		t.Fatalf("compare: %v %+v", err, cmp)
	}
	if v, err := r.Verify(ctx, job, rp2, true, nil); err != nil || !v.OK || v.Objects != 2 {
		t.Fatalf("verify: %v %+v", err, v)
	}
	// Damage an object without changing its size: only the full check sees it.
	obj := r.ObjectPath(job, sha([]byte("alpha")))
	os.WriteFile(obj, []byte("ALPHA"), 0o600)
	if v, _ := r.Verify(ctx, job, rp2, false, nil); !v.OK {
		t.Fatal("quick verification must not read content")
	}
	if v, _ := r.Verify(ctx, job, rp2, true, nil); v.OK || !v.Corrupt {
		t.Fatalf("damaged object not detected: %+v", v)
	}
	os.WriteFile(obj, []byte("alpha"), 0o600)

	// Retention to one restore point: old "beta" content is collected.
	r.DeleteRestorePoint(job, rp1)
	gc, err := r.GarbageCollect(ctx, job, []string{rp2})
	if err != nil || gc.Removed != 1 || gc.Kept != 2 {
		t.Fatalf("gc: %v %+v", err, gc)
	}
	if r.HasObject(job, sha([]byte("beta"))) || !r.HasObject(job, sha([]byte("alpha"))) {
		t.Fatal("GC removed the wrong objects")
	}
	// A missing manifest aborts GC instead of deleting everything.
	if _, err := r.GarbageCollect(ctx, job, []string{"0192f0a2-0000-7000-8000-000000000999"}); err == nil {
		t.Fatal("GC with unreadable manifest must fail")
	}
	if !r.HasObject(job, sha([]byte("alpha"))) {
		t.Fatal("GC deleted objects despite error")
	}
}
