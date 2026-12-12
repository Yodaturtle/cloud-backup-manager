package repo

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestTreeFilesAndStoredFiles(t *testing.T) {
	r, _, _, job, rp, data := backupFixture(t)
	ctx := context.Background()

	// From "/": the parents of the backed-up folder exist only as virtual
	// directories (not backed up themselves) and carry the total size.
	top := "/" + strings.SplitN(strings.TrimPrefix(data, "/"), "/", 2)[0]
	root, err := r.Tree(ctx, job, rp, "/", 100)
	if err != nil || len(root.Entries) != 1 || root.Entries[0].Path != top || !root.Entries[0].Virtual || root.Entries[0].TotalSize < 100000 {
		t.Fatalf("tree /: %v %+v", err, root.Entries)
	}
	inside, err := r.Tree(ctx, job, rp, data, 100)
	if err != nil {
		t.Fatal(err)
	}
	var conf *ManifestEntry
	for _, e := range inside.Entries {
		if e.Virtual {
			t.Errorf("real entry marked virtual: %s", e.Path)
		}
		if e.Path == filepath.Join(data, "conf") {
			conf = e
		}
	}
	if conf == nil || conf.TotalSize != int64(len("a=1\n")+len("deep")) {
		t.Fatalf("folder size: %+v", conf)
	}

	// Flat list sorted by size, largest first; search.
	files, err := r.Files(ctx, job, rp, "", "size", true, 2, 0)
	if err != nil || files.Total < 4 || files.Entries[0].Size != 100000 {
		t.Fatalf("files: %v %+v", err, files)
	}
	if found, _ := r.Files(ctx, job, rp, "DEEP", "path", false, 10, 0); found.Total != 1 {
		t.Fatalf("search: %+v", found)
	}

	// Full backup: every file is newly stored; the hard link has the same
	// content and is stored only once.
	stored, err := r.StoredFiles(ctx, job, rp, "", "", "stored", true, 10, 0)
	if err != nil || stored.Files < 3 || stored.StoredBytes <= 0 || stored.Entries[0].StoredBytes <= 0 {
		t.Fatalf("stored: %v %+v", err, stored)
	}
	dups := 0
	for _, f := range stored.Entries {
		if f.DuplicateOf != "" {
			dups++
		}
	}
	if dups != 1 {
		t.Fatalf("duplicates: %+v", stored.Entries)
	}
	// Against itself as predecessor nothing is new.
	if none, _ := r.StoredFiles(ctx, job, rp, rp, "", "", false, 10, 0); none.Files != 0 {
		t.Fatalf("against itself: %+v", none)
	}
}
