package repo

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"

	"cloudbackupmanager/internal/remote"
)

// backupFixture creates data, backs it up and ingests one restore point.
func backupFixture(t *testing.T) (r *Repo, env remote.Env, out *bytes.Buffer, job, rp, data string) {
	t.Helper()
	env, out = helperEnv(t)
	data = t.TempDir()
	os.MkdirAll(filepath.Join(data, "conf", "sub"), 0o750)
	os.WriteFile(filepath.Join(data, "conf", "app.ini"), []byte("a=1\n"), 0o640)
	os.WriteFile(filepath.Join(data, "conf", "sub", "deep.txt"), []byte("deep"), 0o600)
	os.WriteFile(filepath.Join(data, "big.bin"), bytes.Repeat([]byte("z"), 100000), 0o644)
	os.Link(filepath.Join(data, "big.bin"), filepath.Join(data, "big-link.bin"))
	os.Symlink("conf/app.ini", filepath.Join(data, "link.ini"))
	os.Chown(filepath.Join(data, "conf", "app.ini"), 4242, 4343)
	job = "0192f0a2-0000-7000-8000-00000000000a"
	plan := remote.Plan{SchemaVersion: 1, JobID: job, Name: "t", Hashing: "balanced", Compression: "fast", Sources: []remote.PlanSource{
		{SourceID: "0192f0a2-0000-7000-8000-0000000000b1", Type: "filesystem", Path: data, Recursive: true, Critical: true, MissingPolicy: "fail"}}}
	id, _ := age.GenerateX25519Identity()
	r = New(t.TempDir())
	run := "0192f0a2-0000-7000-8000-000000000101"
	rp = "0192f0a2-0000-7000-8000-000000000201"
	if _, err := r.Ingest(context.Background(), job, rp, run, bytes.NewReader(makePackage(t, env, out, job, run, plan, id)), id); err != nil {
		t.Fatal(err)
	}
	return
}

// restoreVia runs restore-init / restore through backup-admin like the
// central application does (upload path + sha256).
func restoreVia(t *testing.T, env remote.Env, out *bytes.Buffer, r *Repo, job, rp, restoreID string, prefixes []string, opts remote.RestoreOptions, mode string) (*remote.Response, string) {
	t.Helper()
	out.Reset()
	remote.AdminMain([]string{"restore-init", "--restore", restoreID}, env)
	var init struct{ Recipient string }
	resp, _ := remote.ParseResponse(out.Bytes())
	resp.Decode(&init)
	out.Reset()
	var pkg bytes.Buffer
	if _, err := r.BuildRestorePackage(context.Background(), job, rp, prefixes, remote.RestorePlan{Format: 1, RestoreID: restoreID, Options: opts},
		init.Recipient, mode == "preview", &pkg); err != nil {
		t.Fatal(err)
	}
	upload := filepath.Join(t.TempDir(), "upload.age")
	os.WriteFile(upload, pkg.Bytes(), 0o600)
	sum := sha256.Sum256(pkg.Bytes())
	remote.AdminMain([]string{"restore", "--restore", restoreID, "--package", upload, "--sha256", hex.EncodeToString(sum[:]), "--mode", mode}, env)
	resp, err := remote.ParseResponse(out.Bytes())
	if err != nil {
		t.Fatalf("no response: %s", out)
	}
	return resp, upload
}

func TestRestoreRoundTrip(t *testing.T) {
	r, env, out, job, rp, data := backupFixture(t)
	target := t.TempDir()
	opts := remote.RestoreOptions{AlternateRoot: target, Conflict: "overwrite", Verify: "full"}
	id := "0192f0a2-0000-7000-8000-0000000003a1"

	resp, _ := restoreVia(t, env, out, r, job, rp, id, nil, opts, "preview")
	var pv remote.RestorePreview
	if err := resp.Decode(&pv); err != nil || pv.FilesCreate != 4 || pv.FilesOverwrite != 0 || pv.Symlinks != 1 || pv.TotalBytes != 200008 {
		t.Fatalf("preview: %v %+v", err, pv)
	}
	if len(pv.UnknownUIDs) == 0 || pv.UnknownUIDs[0] != 4242 {
		t.Errorf("unknown uid not reported: %+v", pv.UnknownUIDs)
	}

	resp, upload := restoreVia(t, env, out, r, job, rp, id, nil, opts, "apply")
	var res remote.RestoreResult
	if err := resp.Decode(&res); err != nil || res.Failed != 0 || res.Written != 3 || res.Hardlinks != 1 || res.VerifyFailures != 0 {
		t.Fatalf("apply: %v %+v", err, res)
	}
	if _, err := os.Stat(upload); err == nil {
		t.Error("upload not removed after import")
	}
	base := target + data
	raw, _ := os.ReadFile(filepath.Join(base, "conf", "sub", "deep.txt"))
	st, _ := os.Stat(filepath.Join(base, "conf", "app.ini"))
	sys := st.Sys().(*syscall.Stat_t)
	link, _ := os.Readlink(filepath.Join(base, "link.ini"))
	a, _ := os.Stat(filepath.Join(base, "big.bin"))
	b, _ := os.Stat(filepath.Join(base, "big-link.bin"))
	orig, _ := os.Stat(filepath.Join(data, "conf", "app.ini"))
	if string(raw) != "deep" || st.Mode().Perm() != 0o640 || sys.Uid != 4242 || sys.Gid != 4343 || link != "conf/app.ini" ||
		!os.SameFile(a, b) || !st.ModTime().Equal(orig.ModTime()) {
		t.Fatalf("restored metadata wrong: %s %v %d/%d %s same=%v mtime=%v/%v", raw, st.Mode(), sys.Uid, sys.Gid, link, os.SameFile(a, b), st.ModTime(), orig.ModTime())
	}
	if dst, _ := os.Stat(filepath.Join(base, "conf")); dst.Mode().Perm() != 0o750 {
		t.Errorf("directory mode: %v", dst.Mode())
	}

	// Conflict policies and a partial selection.
	os.WriteFile(filepath.Join(base, "conf", "app.ini"), []byte("changed"), 0o600)
	os.WriteFile(filepath.Join(base, "conf", "extra.txt"), []byte("extra"), 0o600)
	sel := []string{filepath.Join(data, "conf")}
	resp, _ = restoreVia(t, env, out, r, job, rp, id, sel, remote.RestoreOptions{AlternateRoot: target, Conflict: "skip", Verify: "full"}, "apply")
	resp.Decode(&res)
	if raw, _ := os.ReadFile(filepath.Join(base, "conf", "app.ini")); string(raw) != "changed" || res.Skipped != 2 {
		t.Fatalf("skip policy: %s %+v", raw, res)
	}
	resp, _ = restoreVia(t, env, out, r, job, rp, id, sel, remote.RestoreOptions{AlternateRoot: target, Conflict: "rename", Verify: "full"}, "apply")
	resp.Decode(&res)
	matches, _ := filepath.Glob(filepath.Join(base, "conf", "app.ini.cbm-restore-*"))
	if raw, _ := os.ReadFile(filepath.Join(base, "conf", "app.ini")); string(raw) != "a=1\n" || len(matches) == 0 {
		t.Fatalf("rename policy failed")
	}
	// Mirror removes files that are not in the restore point.
	resp, _ = restoreVia(t, env, out, r, job, rp, id, sel, remote.RestoreOptions{AlternateRoot: target, Conflict: "overwrite", Verify: "sample",
		Mirror: true, MirrorRoots: []string{filepath.Join(data, "conf")}}, "apply")
	resp.Decode(&res)
	if _, err := os.Stat(filepath.Join(base, "conf", "extra.txt")); err == nil || res.Deleted < 1 {
		t.Fatalf("mirror did not remove extra files: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(base, "big.bin")); err != nil {
		t.Fatal("mirror removed files outside its roots")
	}
	remote.AdminMain([]string{"restore-cleanup", "--restore", id}, env)
}

func TestRestoreRejectsTamperedAndMaliciousPackages(t *testing.T) {
	r, env, out, job, rp, _ := backupFixture(t)
	id := "0192f0a2-0000-7000-8000-0000000003b1"
	opts := remote.RestoreOptions{AlternateRoot: t.TempDir(), Conflict: "overwrite", Verify: "none"}
	remote.AdminMain([]string{"restore-init", "--restore", id}, env)
	var init struct{ Recipient string }
	resp, _ := remote.ParseResponse(out.Bytes())
	resp.Decode(&init)
	out.Reset()

	// Wrong checksum: the normal user swapped the upload.
	var pkg bytes.Buffer
	r.BuildRestorePackage(context.Background(), job, rp, nil, remote.RestorePlan{Format: 1, RestoreID: id, Options: opts}, init.Recipient, false, &pkg)
	upload := filepath.Join(t.TempDir(), "u")
	os.WriteFile(upload, pkg.Bytes(), 0o600)
	remote.AdminMain([]string{"restore", "--restore", id, "--package", upload, "--sha256", strings.Repeat("0", 64), "--mode", "apply"}, env)
	if resp, _ := remote.ParseResponse(out.Bytes()); resp.Error == nil || resp.Error.Code != remote.CodeRestoreInvalid {
		t.Fatalf("checksum mismatch accepted: %s", out)
	}
	out.Reset()

	// A crafted package (encrypted to the public recipient) with a
	// traversal path and an unexpected entry name is refused.
	craft := func(entries string, extra string) []byte {
		var buf bytes.Buffer
		rc, _ := age.ParseX25519Recipient(init.Recipient)
		aw, _ := age.Encrypt(&buf, rc)
		zw, _ := zstd.NewWriter(aw)
		tw := tar.NewWriter(zw)
		plan, _ := json.Marshal(remote.RestorePlan{Format: 1, RestoreID: id, Options: opts})
		for name, data := range map[string]string{"restore.json": string(plan)} {
			tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: 0o600, Typeflag: tar.TypeReg})
			io.WriteString(tw, data)
		}
		tw.WriteHeader(&tar.Header{Name: "entries.jsonl", Size: int64(len(entries)), Mode: 0o600, Typeflag: tar.TypeReg})
		io.WriteString(tw, entries)
		if extra != "" {
			tw.WriteHeader(&tar.Header{Name: extra, Size: 1, Mode: 0o600, Typeflag: tar.TypeReg})
			io.WriteString(tw, "x")
		}
		tw.Close()
		zw.Close()
		aw.Close()
		return buf.Bytes()
	}
	for _, c := range []struct{ entries, extra string }{
		{`{"path":"/srv/../etc/shadow","source_id":"0192f0a2-0000-7000-8000-0000000000b1","type":"dir"}` + "\n", ""},
		{`{"path":"/proc/self/mem","source_id":"0192f0a2-0000-7000-8000-0000000000b1","type":"dir"}` + "\n", ""},
		{`{"path":"/srv/x","source_id":"0192f0a2-0000-7000-8000-0000000000b1","type":"dir"}` + "\n", "../../etc/cron.d/evil"},
	} {
		data := craft(c.entries, c.extra)
		os.WriteFile(upload, data, 0o600)
		sum := sha256.Sum256(data)
		remote.AdminMain([]string{"restore", "--restore", id, "--package", upload, "--sha256", hex.EncodeToString(sum[:]), "--mode", "apply"}, env)
		if resp, _ := remote.ParseResponse(out.Bytes()); resp.Error == nil || resp.Error.Code != remote.CodeRestoreInvalid {
			t.Errorf("malicious package accepted (%v): %s", c, out)
		}
		out.Reset()
	}
}

func TestExportFormats(t *testing.T) {
	r, _, _, job, rp, data := backupFixture(t)
	for _, format := range []string{"tar.zst", "tar.gz", "zip"} {
		var buf bytes.Buffer
		st, err := r.Export(context.Background(), job, rp, nil, format, map[string]any{"job": "t"}, &buf)
		if err != nil || st.Files != 4 || buf.Len() == 0 {
			t.Fatalf("%s: %v %+v", format, err, st)
		}
		if format != "tar.zst" {
			continue
		}
		zr, _ := zstd.NewReader(&buf)
		tr := tar.NewReader(zr)
		names := map[string]*tar.Header{}
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			names[h.Name] = h
			if h.Name == "backup-manifest.json" {
				var m map[string]any
				if err := json.NewDecoder(tr).Decode(&m); err != nil || m["job"] != "t" || len(m["entries"].([]any)) != 8 {
					t.Fatalf("manifest: %v %v", err, m)
				}
			}
		}
		h := names["rootfs"+data+"/conf/app.ini"]
		if h == nil || h.Uid != 4242 || h.Mode != 0o640 || names["rootfs"+data+"/link.ini"].Typeflag != tar.TypeSymlink {
			t.Fatalf("tar entries: %+v", h)
		}
		if a, b := names["rootfs"+data+"/big-link.bin"], names["rootfs"+data+"/big.bin"]; a == nil || b == nil ||
			(a.Typeflag == tar.TypeLink) == (b.Typeflag == tar.TypeLink) {
			t.Error("hardlink not preserved")
		}
	}
}

// : file variety and metadata survive a restore.
func TestRestoreFileVarietyAndMetadata(t *testing.T) {
	env, out := helperEnv(t)
	data := t.TempDir()
	deep := data
	for i := 0; i < 30; i++ {
		deep = filepath.Join(deep, fmt.Sprintf("d%02d", i))
	}
	os.MkdirAll(deep, 0o755)
	os.WriteFile(filepath.Join(deep, "bottom.txt"), []byte("deep"), 0o644)
	os.MkdirAll(filepath.Join(data, "leer"), 0o750)           // empty directory
	os.WriteFile(filepath.Join(data, "leer.txt"), nil, 0o600) // empty file
	os.WriteFile(filepath.Join(data, "Grüße – 日本語 🚀.txt"), []byte("unicode"), 0o644)
	os.MkdirAll(filepath.Join(data, "many"), 0o755)
	for i := 0; i < 2000; i++ {
		os.WriteFile(filepath.Join(data, "many", fmt.Sprintf("f%04d", i)), []byte(fmt.Sprint(i)), 0o644)
	}
	secret := filepath.Join(data, "secret.key")
	os.WriteFile(secret, []byte("root only"), 0o600)
	unix.Setxattr(secret, "user.cbm", []byte("attr-value"), 0)
	aclOK := exec.Command("setfacl", "-m", "u:4242:r", secret).Run() == nil

	job := "0192f0a2-0000-7000-8000-00000000001a"
	plan := remote.Plan{SchemaVersion: 1, JobID: job, Name: "v", Hashing: "balanced", Compression: "fast", Sources: []remote.PlanSource{
		{SourceID: "0192f0a2-0000-7000-8000-0000000000b1", Type: "filesystem", Path: data, Recursive: true, Critical: true, MissingPolicy: "fail"}}}
	id, _ := age.GenerateX25519Identity()
	r := New(t.TempDir())
	rp := "0192f0a2-0000-7000-8000-00000000021a"
	if _, err := r.Ingest(context.Background(), job, rp, "0192f0a2-0000-7000-8000-00000000011a",
		bytes.NewReader(makePackage(t, env, out, job, "0192f0a2-0000-7000-8000-00000000011a", plan, id)), id); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	resp, _ := restoreVia(t, env, out, r, job, rp, "0192f0a2-0000-7000-8000-0000000003d1", nil,
		remote.RestoreOptions{AlternateRoot: target, Conflict: "overwrite", Verify: "full"}, "apply")
	var res remote.RestoreResult
	if err := resp.Decode(&res); err != nil || res.Failed != 0 || res.VerifyFailures != 0 || res.Written != 2004 {
		t.Fatalf("restore: %v %+v", err, res)
	}
	base := target + data
	for _, c := range []struct{ path, want string }{{"Grüße – 日本語 🚀.txt", "unicode"}, {"leer.txt", ""}, {"many/f1999", "1999"}} {
		if got, err := os.ReadFile(filepath.Join(base, c.path)); err != nil || string(got) != c.want {
			t.Errorf("%s: %q %v", c.path, got, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(target+deep, "bottom.txt")); string(b) != "deep" {
		t.Error("deep tree not restored")
	}
	if st, err := os.Stat(filepath.Join(base, "leer")); err != nil || !st.IsDir() || st.Mode().Perm() != 0o750 {
		t.Errorf("empty directory: %v %v", err, st)
	}
	restored := filepath.Join(base, "secret.key")
	st, _ := os.Stat(restored)
	buf := make([]byte, 64)
	n, _ := unix.Getxattr(restored, "user.cbm", buf)
	orig, _ := os.Stat(secret) // with an ACL the group bits show the mask
	if st.Mode().Perm() != orig.Mode().Perm() || st.Sys().(*syscall.Stat_t).Uid != 0 || string(buf[:n]) != "attr-value" {
		t.Fatalf("metadata: %v uid=%d xattr=%q", st.Mode(), st.Sys().(*syscall.Stat_t).Uid, buf[:n])
	}
	if aclOK {
		acl, _ := exec.Command("getfacl", "-n", restored).Output()
		if !strings.Contains(string(acl), "user:4242:r--") {
			t.Errorf("ACL not restored:\n%s", acl)
		}
	}
}

// : a manifest that places a symlink where a directory is
// expected cannot redirect writes outside the restore root.
func TestRestoreSymlinkRedirectIsRefused(t *testing.T) {
	r, env, out, job, rp, _ := backupFixture(t)
	outside := t.TempDir() // the "attacker" target
	id := "0192f0a2-0000-7000-8000-0000000003e1"
	target := t.TempDir()
	remote.AdminMain([]string{"restore-init", "--restore", id}, env)
	var init struct{ Recipient string }
	resp, _ := remote.ParseResponse(out.Bytes())
	resp.Decode(&init)
	out.Reset()
	content := []byte("owned")
	h := sha(content)
	src := "0192f0a2-0000-7000-8000-0000000000b1"
	entries := fmt.Sprintf(`{"path":"/srv/x","source_id":%q,"type":"symlink","link":%q}
{"path":"/srv/x/passwd","source_id":%q,"type":"file","size":5,"hash":%q,"mode":420}
`, src, outside, src, h)
	var buf bytes.Buffer
	rc, _ := age.ParseX25519Recipient(init.Recipient)
	aw, _ := age.Encrypt(&buf, rc)
	zw, _ := zstd.NewWriter(aw)
	tw := tar.NewWriter(zw)
	plan, _ := json.Marshal(remote.RestorePlan{Format: 1, RestoreID: id, Options: remote.RestoreOptions{AlternateRoot: target, Conflict: "overwrite", Verify: "none"}})
	for _, f := range []struct {
		name string
		data []byte
	}{{"restore.json", plan}, {"entries.jsonl", []byte(entries)}, {"objects/" + h, content}} {
		tw.WriteHeader(&tar.Header{Name: f.name, Size: int64(len(f.data)), Mode: 0o600, Typeflag: tar.TypeReg})
		tw.Write(f.data)
	}
	tw.Close()
	zw.Close()
	aw.Close()
	upload := filepath.Join(t.TempDir(), "u")
	os.WriteFile(upload, buf.Bytes(), 0o600)
	sum := sha256.Sum256(buf.Bytes())
	remote.AdminMain([]string{"restore", "--restore", id, "--package", upload, "--sha256", hex.EncodeToString(sum[:]), "--mode", "apply"}, env)
	if _, err := os.Stat(filepath.Join(outside, "passwd")); err == nil {
		t.Fatal("write was redirected through a restored symlink")
	}
	_ = r
	_ = job
	_ = rp
}
