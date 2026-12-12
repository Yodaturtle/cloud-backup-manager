package repo

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"cloudbackupmanager/internal/remote"
)

type staticKeys map[string][]byte

func (s staticKeys) JobKey(job string) ([]byte, error) { return s[job], nil }

func TestObjectStreamRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	for _, size := range []int{0, 1, objChunk - 1, objChunk, objChunk + 1, 3*objChunk + 5} {
		data := bytes.Repeat([]byte("x"), size)
		hash := sha(data)
		var buf bytes.Buffer
		w, _ := newEncWriter(&buf, key, hash)
		w.Write(data)
		w.Close()
		if int64(buf.Len()) != EncryptedSize(int64(size)) {
			t.Fatalf("size %d: stored %d, expected %d", size, buf.Len(), EncryptedSize(int64(size)))
		}
		f, _ := os.CreateTemp(t.TempDir(), "o")
		f.Write(buf.Bytes())
		f.Close()
		if err := checkEncrypted(f.Name(), key, hash); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		// Truncation (dropping the final chunk) and a foreign hash fail.
		if size > objChunk {
			os.WriteFile(f.Name(), buf.Bytes()[:objHeaderLen+objChunk+16], 0o600)
			if checkEncrypted(f.Name(), key, hash) == nil {
				t.Fatal("truncated object accepted")
			}
		}
		os.WriteFile(f.Name(), buf.Bytes(), 0o600)
		if checkEncrypted(f.Name(), key, sha([]byte("other"))) == nil {
			t.Fatal("object accepted under another hash")
		}
	}
}

func TestEncryptedRepository(t *testing.T) {
	r, env, out, job, rp, data := backupFixture(t) // plaintext restore point
	ctx := context.Background()
	key := bytes.Repeat([]byte{9}, 32)
	r.SetKeys(staticKeys{job: key})
	// Existing plaintext objects are converted; content stays readable.
	n, err := r.EncryptObjects(job, key, func() bool { return false })
	if err != nil || n != 3 {
		t.Fatalf("convert: %d %v", n, err)
	}
	obj := r.ObjectPath(job, sha([]byte("deep")))
	raw, _ := os.ReadFile(obj)
	if !strings.HasPrefix(string(raw), objMagic) || bytes.Contains(raw, []byte("deep")) {
		t.Fatal("object not encrypted at rest")
	}
	if v, err := r.Verify(ctx, job, rp, true, nil); err != nil || !v.OK {
		t.Fatalf("verify encrypted: %v %+v", err, v)
	}
	// Restore and export read through the decryption.
	target := t.TempDir()
	resp, _ := restoreVia(t, env, out, r, job, rp, "0192f0a2-0000-7000-8000-0000000003c1", nil,
		remote.RestoreOptions{AlternateRoot: target, Conflict: "overwrite", Verify: "full"}, "apply")
	var res remote.RestoreResult
	if err := resp.Decode(&res); err != nil || res.Failed != 0 || res.VerifyFailures != 0 {
		t.Fatalf("restore from encrypted repository: %v %+v", err, res)
	}
	if got, _ := os.ReadFile(target + data + "/conf/sub/deep.txt"); string(got) != "deep" {
		t.Fatalf("restored content: %q", got)
	}
	var buf bytes.Buffer
	if _, err := r.Export(ctx, job, rp, nil, "tar.gz", map[string]any{}, &buf); err != nil {
		t.Fatal(err)
	}
	// Tampering is detected by the full verification.
	raw[len(raw)-3] ^= 0xff
	os.WriteFile(obj, raw, 0o600)
	if v, _ := r.Verify(ctx, job, rp, true, nil); v.OK {
		t.Fatal("tampered encrypted object not detected")
	}
	// Without the key the object cannot be read.
	r.SetKeys(staticKeys{})
	if _, err := r.OpenObject(job, sha([]byte("alpha-missing"))); err == nil {
		t.Fatal("missing object opened")
	}
	if rc, err := r.OpenObject(job, sha(bytes.Repeat([]byte("z"), 100000))); err == nil {
		io.Copy(io.Discard, rc)
		rc.Close()
		t.Fatal("encrypted object opened without key")
	}
}

func TestIngestRepairsDamagedObject(t *testing.T) {
	r := New(t.TempDir())
	job := "0192f0a2-0000-7000-8000-00000000000a"
	os.MkdirAll(r.JobDir(job)+"/objects/tmp", 0o700)
	data := []byte("content of a damaged object")
	h := sha(data)
	if _, stored, err := r.storeObject(job, h, bytes.NewReader(data)); err != nil || !stored {
		t.Fatal(err)
	}
	os.WriteFile(r.ObjectPath(job, h), []byte("bit rot"), 0o600)
	if _, stored, err := r.storeObject(job, h, bytes.NewReader(data)); err != nil || !stored {
		t.Fatalf("damaged object not replaced: %v", err)
	}
	if !r.objectIntact(job, h) {
		t.Fatal("object still damaged")
	}
	// An intact object is kept.
	if _, stored, _ := r.storeObject(job, h, bytes.NewReader(data)); stored {
		t.Fatal("intact object rewritten")
	}
}
