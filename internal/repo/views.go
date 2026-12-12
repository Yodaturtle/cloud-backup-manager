package repo

import (
	"context"
	"database/sql"
	"encoding/hex"
	"os"
	"sort"
	"strings"
	"sync"
)

// rangeOf returns the byte range of all paths below dir ("/" = all).
func rangeOf(dir string) (lo, hi string) {
	if dir == "/" {
		return "/", "0" // every absolute path; '0' follows '/'
	}
	d := strings.TrimSuffix(dir, "/")
	return d + "/", d + "0"
}

func subtreeSize(ctx context.Context, db *sql.DB, dir string) int64 {
	lo, hi := rangeOf(dir)
	var n sql.NullInt64
	db.QueryRowContext(ctx, `SELECT SUM(size) FROM entries WHERE path >= ? AND path < ? AND type = 'file'`, lo, hi).Scan(&n)
	return n.Int64
}

// Tree lists one level of the restore point as a directory tree starting
// at "/". Directories carry the total size of their
// files. Parent directories of backed-up paths that were not backed up
// themselves (e.g. /etc when only /etc/localtime was selected) appear as
// virtual entries so the structure is visible but clearly marked.
func (r *Repo) Tree(ctx context.Context, job, rp, dir string, limit int) (*Listing, error) {
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if dir == "" {
		dir = "/"
	}
	lo, hi := rangeOf(dir)
	out := &Listing{Path: dir, Entries: []*ManifestEntry{}}
	// Real entries directly below dir.
	rows, err := db.QueryContext(ctx, `SELECT `+entryCols+` FROM entries WHERE path >= ? AND path < ? AND instr(substr(path, ?), '/') = 0
		ORDER BY type <> 'dir', path LIMIT ?`, lo, hi, len(lo)+1, limit+1)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if len(out.Entries) == limit {
			out.Truncated = true
			break
		}
		if e.Path == dir {
			continue
		}
		have[e.Path] = true
		out.Entries = append(out.Entries, e)
	}
	rows.Close()
	// Virtual parents: the next path segment of every source root below dir
	// that has no entry of its own.
	roots, err := db.QueryContext(ctx, `SELECT MIN(path) FROM entries GROUP BY source_id`)
	if err != nil {
		return nil, err
	}
	var virtual []string
	for roots.Next() {
		var root string
		if roots.Scan(&root) != nil || !strings.HasPrefix(root, lo) || root == dir {
			continue
		}
		next := lo + strings.SplitN(strings.TrimPrefix(root, lo), "/", 2)[0]
		if next != root && !have[next] {
			have[next] = true
			virtual = append(virtual, next)
		}
	}
	roots.Close()
	sort.Strings(virtual)
	var vEntries []*ManifestEntry
	for _, p := range virtual {
		vEntries = append(vEntries, &ManifestEntry{Path: p, Name: p[strings.LastIndex(p, "/")+1:], Type: "dir", Virtual: true})
	}
	out.Entries = append(vEntries, out.Entries...)
	for _, e := range out.Entries {
		if e.Type == "dir" {
			e.TotalSize = subtreeSize(ctx, db, e.Path)
		}
	}
	sort.SliceStable(out.Entries, func(i, j int) bool {
		a, b := out.Entries[i], out.Entries[j]
		if (a.Type == "dir") != (b.Type == "dir") {
			return a.Type == "dir"
		}
		return a.Path < b.Path
	})
	return out, nil
}

// FileList is a page of a flat file list.
type FileList struct {
	Entries []*ManifestEntry `json:"entries"`
	Total   int64            `json:"total"`
}

var fileSorts = map[string]string{"path": "path", "size": "size", "mtime": "mtime_ns"}

// Files lists all files (and symlinks) of a restore point, searchable,
// sortable and paged – the flat view of the "Files" tab.
func (r *Repo) Files(ctx context.Context, job, rp, q, sortBy string, desc bool, limit, offset int) (*FileList, error) {
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	col, ok := fileSorts[sortBy]
	if !ok {
		col = "path"
	}
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	where := `type IN ('file', 'symlink')`
	args := []any{}
	if q = strings.TrimSpace(q); q != "" {
		where += ` AND instr(lower(path), lower(?)) > 0`
		args = append(args, q)
	}
	out := &FileList{Entries: []*ManifestEntry{}}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entries WHERE `+where, args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT `+entryCols+` FROM entries WHERE `+where+` ORDER BY `+col+` `+dir+`, path LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out.Entries = append(out.Entries, e)
	}
	return out, rows.Err()
}

// StoredFile is a file whose content this restore point added to the
// repository (compared with its predecessor in the chain).
type StoredFile struct {
	Path        string `json:"path"`
	Size        int64  `json:"size"`         // file size
	StoredBytes int64  `json:"stored_bytes"` // size of the object on disk (compressed, encrypted)
	MtimeNs     int64  `json:"mtime_ns"`
	// DuplicateOf: another file of this point has the same content; it is
	// stored only once (under that path).
	DuplicateOf string `json:"duplicate_of,omitempty"`
}

// StoredList is the result of StoredFiles.
type StoredList struct {
	Entries     []StoredFile `json:"entries"`
	Total       int          `json:"total"`
	Files       int          `json:"files"`        // all new files (before search)
	StoredBytes int64        `json:"stored_bytes"` // on disk, all new files
	Size        int64        `json:"size"`         // file sizes, all new files
}

var storedCache = struct {
	sync.Mutex
	keys []string
	data map[string][]StoredFile
}{data: map[string][]StoredFile{}}

// StoredFiles lists the files whose content was newly stored with this
// restore point: content the predecessor (prev, "" for the full backup)
// does not reference. These files are what the point's stored size
// consists of (plus its manifest). Results are cached per point and
// predecessor (they never change for that pair).
func (r *Repo) StoredFiles(ctx context.Context, job, rp, prev, q, sortBy string, desc bool, limit, offset int) (*StoredList, error) {
	key := job + "/" + rp + "/" + prev
	storedCache.Lock()
	all, ok := storedCache.data[key]
	storedCache.Unlock()
	if !ok {
		var before hashSet
		var err error
		if prev != "" {
			if before, err = r.manifestHashes(ctx, job, prev); err != nil {
				return nil, err
			}
		}
		db, err := r.OpenManifest(job, rp)
		if err != nil {
			return nil, err
		}
		rows, err := db.QueryContext(ctx, `SELECT path, COALESCE(size, 0), COALESCE(mtime_ns, 0), content_hash FROM entries
			WHERE type = 'file' AND content_hash IS NOT NULL ORDER BY path`)
		if err != nil {
			db.Close()
			return nil, err
		}
		first := map[string]string{}
		for rows.Next() {
			var f StoredFile
			var h string
			if err := rows.Scan(&f.Path, &f.Size, &f.MtimeNs, &h); err != nil {
				rows.Close()
				db.Close()
				return nil, err
			}
			var k [32]byte
			if b, err := hex.DecodeString(h); err == nil && len(b) == 32 {
				copy(k[:], b)
			}
			if _, old := before[k]; old {
				continue
			}
			if p, dup := first[h]; dup {
				f.DuplicateOf = p
			} else {
				first[h] = f.Path
				if info, err := os.Stat(r.ObjectPath(job, h)); err == nil {
					f.StoredBytes = info.Size()
				}
			}
			all = append(all, f)
		}
		rows.Close()
		db.Close()
		storedCache.Lock()
		storedCache.data[key] = all
		storedCache.keys = append(storedCache.keys, key)
		if len(storedCache.keys) > 6 {
			delete(storedCache.data, storedCache.keys[0])
			storedCache.keys = storedCache.keys[1:]
		}
		storedCache.Unlock()
	}
	out := &StoredList{Entries: []StoredFile{}, Files: len(all)}
	var match []StoredFile
	q = strings.ToLower(strings.TrimSpace(q))
	for _, f := range all {
		out.StoredBytes += f.StoredBytes
		out.Size += f.Size
		if q == "" || strings.Contains(strings.ToLower(f.Path), q) {
			match = append(match, f)
		}
	}
	less := func(i, j int) bool { return match[i].Path < match[j].Path }
	switch sortBy {
	case "size":
		less = func(i, j int) bool { return match[i].Size < match[j].Size }
	case "stored":
		less = func(i, j int) bool { return match[i].StoredBytes < match[j].StoredBytes }
	case "mtime":
		less = func(i, j int) bool { return match[i].MtimeNs < match[j].MtimeNs }
	}
	sort.SliceStable(match, func(i, j int) bool {
		if desc {
			return less(j, i)
		}
		return less(i, j)
	})
	out.Total = len(match)
	if offset < len(match) {
		end := min(offset+limit, len(match))
		out.Entries = match[offset:end]
	}
	return out, nil
}
