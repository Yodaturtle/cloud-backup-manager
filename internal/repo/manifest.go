package repo

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"cloudbackupmanager/internal/remote"
)

// ManifestEntry is one row of a restore point manifest (API view).
type ManifestEntry struct {
	Path     string `json:"path"`
	Name     string `json:"name"`
	SourceID string `json:"source_id"`
	Type     string `json:"type"`
	Size     int64  `json:"size"`
	MtimeNs  int64  `json:"mtime_ns"`
	Mode     uint32 `json:"mode"`
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
	User     string `json:"user"`
	Group    string `json:"group"`
	Link     string `json:"link,omitempty"`
	Hash     string `json:"hash,omitempty"`
	Xattrs   string `json:"-"`
	Children int64  `json:"children,omitempty"`
	// TotalSize is the size of all files below a directory (tree view).
	TotalSize int64 `json:"total_size,omitempty"`
	// Virtual marks a parent directory that only exists in the tree because
	// something below it was backed up; the directory itself was not.
	Virtual bool `json:"virtual,omitempty"`
}

const entryCols = `path, source_id, type, COALESCE(size, 0), COALESCE(mtime_ns, 0), COALESCE(mode, 0), COALESCE(uid, 0), COALESCE(gid, 0),
	COALESCE(username, ''), COALESCE(groupname, ''), COALESCE(symlink_target, ''), COALESCE(content_hash, ''), COALESCE(xattrs_json, '')`

func scanEntry(rows interface{ Scan(...any) error }) (*ManifestEntry, error) {
	var e ManifestEntry
	if err := rows.Scan(&e.Path, &e.SourceID, &e.Type, &e.Size, &e.MtimeNs, &e.Mode, &e.UID, &e.GID, &e.User, &e.Group, &e.Link, &e.Hash, &e.Xattrs); err != nil {
		return nil, err
	}
	e.Name = e.Path[strings.LastIndex(e.Path, "/")+1:]
	if e.Path == "/" {
		e.Name = "/"
	}
	return &e, nil
}

// Listing is a directory listing inside a restore point.
type Listing struct {
	Path      string           `json:"path"`
	Entries   []*ManifestEntry `json:"entries"`
	Truncated bool             `json:"truncated"`
}

// Roots returns the root entry of every source (grouped by source). A source root sorts before all paths below it.
func (r *Repo) Roots(ctx context.Context, job, rp string) (*Listing, error) {
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT `+entryCols+` FROM entries WHERE path IN (SELECT MIN(path) FROM entries GROUP BY source_id) ORDER BY path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &Listing{Path: "", Entries: []*ManifestEntry{}}
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		e.Name = e.Path
		out.Entries = append(out.Entries, e)
	}
	return out, rows.Err()
}

// Children lists the direct children of dir. Paths are compared as byte
// ranges, so no LIKE escaping is needed and the primary key index is used.
func (r *Repo) Children(ctx context.Context, job, rp, dir string, limit int) (*Listing, error) {
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	prefix := strings.TrimSuffix(dir, "/") + "/"
	upper := strings.TrimSuffix(dir, "/") + "0" // '0' follows '/' in byte order
	rows, err := db.QueryContext(ctx, `SELECT `+entryCols+` FROM entries WHERE path >= ? AND path < ? AND instr(substr(path, ?), '/') = 0
		ORDER BY type <> 'dir', path LIMIT ?`, prefix, upper, len(prefix)+1, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &Listing{Path: dir, Entries: []*ManifestEntry{}}
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		if len(out.Entries) == limit {
			out.Truncated = true
			break
		}
		out.Entries = append(out.Entries, e)
	}
	return out, rows.Err()
}

// Search finds entries whose path contains q (case-insensitive).
func (r *Repo) Search(ctx context.Context, job, rp, q string, limit int) (*Listing, error) {
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT `+entryCols+` FROM entries WHERE instr(lower(path), lower(?)) > 0 ORDER BY path LIMIT ?`, q, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &Listing{Path: "", Entries: []*ManifestEntry{}}
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		if len(out.Entries) == limit {
			out.Truncated = true
			break
		}
		out.Entries = append(out.Entries, e)
	}
	return out, rows.Err()
}

// Change is one difference between two restore points.
type Change struct {
	Path    string `json:"path"`
	Change  string `json:"change"` // added, changed, deleted, metadata
	OldSize int64  `json:"old_size"`
	NewSize int64  `json:"new_size"`
	OldHash string `json:"old_hash,omitempty"`
	NewHash string `json:"new_hash,omitempty"`
	Type    string `json:"type"`
}

// Comparison summarizes the differences.
type Comparison struct {
	Counts    map[string]int64 `json:"counts"`
	Changes   []Change         `json:"changes"`
	Truncated bool             `json:"truncated"`
}

// Compare merges both manifests ordered by path (constant memory).
func (r *Repo) Compare(ctx context.Context, job, oldRP, newRP string, limit int) (*Comparison, error) {
	odb, err := r.OpenManifest(job, oldRP)
	if err != nil {
		return nil, err
	}
	defer odb.Close()
	ndb, err := r.OpenManifest(job, newRP)
	if err != nil {
		return nil, err
	}
	defer ndb.Close()
	orows, err := odb.QueryContext(ctx, `SELECT `+entryCols+` FROM entries ORDER BY path`)
	if err != nil {
		return nil, err
	}
	defer orows.Close()
	nrows, err := ndb.QueryContext(ctx, `SELECT `+entryCols+` FROM entries ORDER BY path`)
	if err != nil {
		return nil, err
	}
	defer nrows.Close()
	next := func(rows *sql.Rows) (*ManifestEntry, error) {
		if !rows.Next() {
			return nil, rows.Err()
		}
		return scanEntry(rows)
	}
	out := &Comparison{Counts: map[string]int64{"added": 0, "changed": 0, "deleted": 0, "metadata": 0}, Changes: []Change{}}
	add := func(c Change) {
		out.Counts[c.Change]++
		if len(out.Changes) < limit {
			out.Changes = append(out.Changes, c)
		} else {
			out.Truncated = true
		}
	}
	o, err := next(orows)
	if err != nil {
		return nil, err
	}
	n, err := next(nrows)
	if err != nil {
		return nil, err
	}
	for o != nil || n != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch {
		case n == nil || (o != nil && o.Path < n.Path):
			add(Change{Path: o.Path, Change: "deleted", OldSize: o.Size, OldHash: o.Hash, Type: o.Type})
			if o, err = next(orows); err != nil {
				return nil, err
			}
		case o == nil || n.Path < o.Path:
			add(Change{Path: n.Path, Change: "added", NewSize: n.Size, NewHash: n.Hash, Type: n.Type})
			if n, err = next(nrows); err != nil {
				return nil, err
			}
		default:
			c := Change{Path: n.Path, OldSize: o.Size, NewSize: n.Size, OldHash: o.Hash, NewHash: n.Hash, Type: n.Type}
			switch {
			case o.Type != n.Type || o.Hash != n.Hash || o.Link != n.Link:
				c.Change = "changed"
				add(c)
			case o.Mode != n.Mode || o.UID != n.UID || o.GID != n.GID || o.Xattrs != n.Xattrs || (n.Type == "file" && o.MtimeNs != n.MtimeNs):
				c.Change = "metadata"
				add(c)
			}
			if o, err = next(orows); err != nil {
				return nil, err
			}
			if n, err = next(nrows); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// VerifyResult is the outcome of a restore point verification.
type VerifyResult struct {
	OK       bool     `json:"ok"`
	Entries  int64    `json:"entries"`
	Objects  int64    `json:"objects"`
	Bytes    int64    `json:"bytes"`
	Problems []string `json:"problems"`
	// Corrupt is true when data is missing or damaged (not merely an I/O
	// problem while reading the manifest).
	Corrupt bool `json:"corrupt"`
}

func (v *VerifyResult) problem(format string, args ...any) {
	v.OK = false
	if len(v.Problems) < 50 {
		v.Problems = append(v.Problems, fmt.Sprintf(format, args...))
	}
}

// Verify checks a restore point: manifest readable and consistent, every
// referenced object present and (with full) re-hashed and of the size the
// manifest expects.
func (r *Repo) Verify(ctx context.Context, job, rp string, full bool, progress func(done, total int64)) (*VerifyResult, error) {
	res := &VerifyResult{OK: true, Problems: []string{}}
	if _, err := os.Stat(r.ManifestPath(job, rp)); err != nil {
		res.problem("manifest is missing")
		res.Corrupt = true
		return res, nil
	}
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var check string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&check); err != nil || check != "ok" {
		res.problem("manifest database is damaged")
		res.Corrupt = true
		return res, nil
	}
	// Internal consistency of entries.
	var bad int64
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entries WHERE substr(path, 1, 1) <> '/' OR type NOT IN ('file', 'dir', 'symlink')
		OR (type = 'file' AND (content_hash IS NULL OR length(content_hash) <> 64 OR size < 0))
		OR (type <> 'file' AND content_hash IS NOT NULL)`).Scan(&bad)
	if bad > 0 {
		res.problem("%d manifest entries are inconsistent", bad)
		res.Corrupt = true
	}
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entries`).Scan(&res.Entries)
	var total int64
	db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT content_hash) FROM entries WHERE content_hash IS NOT NULL`).Scan(&total)
	rows, err := db.QueryContext(ctx, `SELECT content_hash, MAX(size) FROM entries WHERE content_hash IS NOT NULL GROUP BY content_hash`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var h string
		var size int64
		if err := rows.Scan(&h, &size); err != nil {
			return nil, err
		}
		res.Objects++
		if !remote.ValidHash(h) {
			continue
		}
		st, err := os.Stat(r.ObjectPath(job, h))
		expected := size
		if err == nil && r.objectEncrypted(job, h) {
			expected = EncryptedSize(size)
		}
		switch {
		case err != nil:
			res.problem("object %s is missing", h[:12])
			res.Corrupt = true
		case st.Size() != expected:
			res.problem("object %s has size %d, expected %d", h[:12], st.Size(), expected)
			res.Corrupt = true
		case full:
			sum, n, err := r.hashObject(job, h)
			res.Bytes += n
			if err != nil {
				res.problem("object %s cannot be read: %v", h[:12], err)
			} else if sum != h {
				res.problem("object %s is damaged (hash mismatch)", h[:12])
				res.Corrupt = true
			}
		}
		if progress != nil && res.Objects%200 == 0 {
			progress(res.Objects, total)
		}
	}
	return res, rows.Err()
}

func (r *Repo) hashObject(job, hash string) (string, int64, error) {
	f, err := r.OpenObject(job, hash)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// Statistics reads statistics.json of a restore point.
func (r *Repo) Statistics(job, rp string) map[string]any {
	raw, err := os.ReadFile(r.RestorePointDir(job, rp) + "/statistics.json")
	if err != nil {
		return nil
	}
	var m map[string]any
	json.Unmarshal(raw, &m)
	return m
}
