package repo

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cloudbackupmanager/internal/remote"
)

// TestLoadManifests measures browsing, search and comparison with very
// large manifests. Run with CBM_LOAD_TEST=1 [CBM_LOAD_ENTRIES=n].
func TestLoadManifests(t *testing.T) {
	if os.Getenv("CBM_LOAD_TEST") == "" {
		t.Skip("set CBM_LOAD_TEST=1")
	}
	n := 1_000_000
	if v := os.Getenv("CBM_LOAD_ENTRIES"); v != "" {
		fmt.Sscan(v, &n)
	}
	ctx := context.Background()
	r := New(t.TempDir())
	job := "0192f0a2-0000-7000-8000-00000000000a"
	hash, hash2 := sha([]byte("x")), sha([]byte("y"))
	build := func(rp string, variant int) time.Duration {
		dir := r.RestorePointDir(job, rp)
		os.MkdirAll(dir, 0o700)
		pr, pw := io.Pipe()
		go func() {
			w := bufio.NewWriter(pw)
			enc := json.NewEncoder(w)
			src := "0192f0a2-0000-7000-8000-0000000000b1"
			enc.Encode(remote.Entry{Path: "/data", SourceID: src, Type: "dir", Mode: 0o755})
			for d := 0; d < n/1000; d++ {
				enc.Encode(remote.Entry{Path: fmt.Sprintf("/data/d%05d", d), SourceID: src, Type: "dir", Mode: 0o755})
				for f := 0; f < 1000; f++ {
					h := hash
					if variant == 1 && f%100 == 0 {
						h = hash2 // one percent changed
					}
					enc.Encode(remote.Entry{Path: fmt.Sprintf("/data/d%05d/f%04d.txt", d, f), SourceID: src, Type: "file", Size: 1,
						Hash: h, Mode: 0o644})
				}
			}
			w.Flush()
			pw.Close()
		}()
		start := time.Now()
		if err := r.writeManifest(ctx, filepath.Join(dir, "manifest.sqlite"), pr, &IngestResult{}, nil); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	a, b := "0192f0a2-0000-7000-8000-000000000201", "0192f0a2-0000-7000-8000-000000000202"
	t.Logf("entries: %d", n)
	t.Logf("write manifest A: %v", build(a, 0))
	t.Logf("write manifest B: %v", build(b, 1))
	st, _ := os.Stat(r.ManifestPath(job, a))
	t.Logf("manifest size: %.1f MiB", float64(st.Size())/(1<<20))
	measure := func(name string, fn func() error) {
		start := time.Now()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		d := time.Since(start)
		t.Logf("%-24s %v", name, d)
	}
	measure("roots", func() error { _, err := r.Roots(ctx, job, a); return err })
	measure("children (1000)", func() error { _, err := r.Children(ctx, job, a, fmt.Sprintf("/data/d%05d", n/2000), 5000); return err })
	measure("children (top level)", func() error { _, err := r.Children(ctx, job, a, "/data", 200); return err })
	measure("search", func() error { _, err := r.Search(ctx, job, a, "f0999", 200); return err })
	measure("compare", func() error {
		c, err := r.Compare(ctx, job, a, b, 200)
		if err == nil && c.Counts["changed"] != int64(n/100) {
			return fmt.Errorf("counts: %v", c.Counts)
		}
		return err
	})
}
