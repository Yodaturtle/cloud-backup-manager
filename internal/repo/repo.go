// Package repo implements the local repository: a content-addressed object
// store per job and one complete manifest (SQLite) per restore point.
package repo

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
	_ "modernc.org/sqlite" // SQLite driver for manifest databases

	"cloudbackupmanager/internal/remote"
)

// Error codes of the repository.
const (
	CodePackageInvalid = "PACKAGE_INVALID"
	CodeObjectMismatch = "OBJECT_HASH_MISMATCH"
	CodeMissingObject  = "OBJECT_MISSING"
	CodeRepositoryFull = "REPOSITORY_FULL"
)

// Error is a repository error with a code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Repo is the repository root (/data/repository).
type Repo struct {
	root string
	keys KeyProvider
}

// New returns a repository rooted at dir.
func New(dir string) *Repo { return &Repo{root: dir} }

// Root returns the repository directory.
func (r *Repo) Root() string { return r.root }

// JobDir returns the directory of a job.
func (r *Repo) JobDir(job string) string { return filepath.Join(r.root, "jobs", job) }

// ObjectPath returns objects/sha256/ab/cd/<hash>.
func (r *Repo) ObjectPath(job, hash string) string {
	return filepath.Join(r.JobDir(job), "objects", "sha256", hash[:2], hash[2:4], hash)
}

// RestorePointDir returns the directory of a committed restore point.
func (r *Repo) RestorePointDir(job, rp string) string {
	return filepath.Join(r.JobDir(job), "restore-points", rp)
}

// ManifestPath returns the manifest database of a restore point.
func (r *Repo) ManifestPath(job, rp string) string {
	return filepath.Join(r.RestorePointDir(job, rp), "manifest.sqlite")
}

// HasObject reports whether an object exists.
func (r *Repo) HasObject(job, hash string) bool {
	st, err := os.Stat(r.ObjectPath(job, hash))
	return err == nil && st.Mode().IsRegular()
}

// PartialPath is the download target of a run's transport package.
func (r *Repo) PartialPath(run string) string {
	return filepath.Join(r.root, "temp", run+".partial")
}

// IngestResult summarizes an ingested package.
type IngestResult struct {
	Info           remote.PackageInfo
	Files          int64
	Entries        int64
	LogicalBytes   int64
	NewObjects     int64
	NewObjectBytes int64
	Duration       time.Duration
}

// manifestSchema is the SQLite schema of a restore point manifest.
const manifestSchema = `
CREATE TABLE entries (
    path TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    type TEXT NOT NULL,
    size INTEGER,
    mtime_ns INTEGER,
    mode INTEGER,
    uid INTEGER,
    gid INTEGER,
    username TEXT,
    groupname TEXT,
    symlink_target TEXT,
    content_hash TEXT,
    acl_json TEXT,
    xattrs_json TEXT,
    hardlink_id TEXT
);
CREATE INDEX idx_entries_source ON entries(source_id);
CREATE INDEX idx_entries_hash ON entries(content_hash);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`

// Ingest decrypts and validates a transport package and creates the
// restore point atomically: it is built in restore-points/.pending and
// renamed only after all integrity checks passed.
func (r *Repo) Ingest(ctx context.Context, job, rp, expectRun string, pkg io.Reader, id *age.X25519Identity) (*IngestResult, error) {
	return r.IngestWithProgress(ctx, job, rp, expectRun, pkg, id, nil)
}

// Ingest steps reported through IngestProgress.Step.
const (
	IngestStepObjects  = "objects"
	IngestStepManifest = "manifest"
	IngestStepSync     = "sync"
	IngestStepVerify   = "verify"
)

// IngestProgress receives progress of an ingest. All callbacks are optional.
type IngestProgress struct {
	// Objects is the number of payload objects announced by the server
	// (0 = unknown).
	Objects int64
	// Step is called when a new step starts.
	Step func(step string)
	// Items reports processed items of the current step; total 0 = unknown.
	Items func(done, total int64)
}

func (p *IngestProgress) step(s string) {
	if p != nil && p.Step != nil {
		p.Step(s)
	}
}

func (p *IngestProgress) items(done, total int64) {
	if p != nil && p.Items != nil {
		p.Items(done, total)
	}
}

// IngestWithProgress is Ingest with progress callbacks.
func (r *Repo) IngestWithProgress(ctx context.Context, job, rp, expectRun string, pkg io.Reader, id *age.X25519Identity, prog *IngestProgress) (*IngestResult, error) {
	started := time.Now()
	var objectsTotal int64
	if prog != nil {
		objectsTotal = prog.Objects
	}
	var processed int64
	pending := filepath.Join(r.JobDir(job), "restore-points", ".pending", rp)
	os.RemoveAll(pending)
	if err := os.MkdirAll(pending, 0o700); err != nil {
		return nil, err
	}
	for _, d := range []string{filepath.Join(r.JobDir(job), "objects", "tmp"), filepath.Join(r.JobDir(job), "exports"), filepath.Join(r.JobDir(job), "metadata")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(pending)
		}
	}()

	ar, err := age.Decrypt(pkg, id)
	if err != nil {
		return nil, errf(CodePackageInvalid, "package cannot be decrypted: %v", err)
	}
	zr, err := zstd.NewReader(ar)
	if err != nil {
		return nil, errf(CodePackageInvalid, "package is not zstd compressed: %v", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	res := &IngestResult{}
	prog.step(IngestStepObjects)
	prog.items(0, objectsTotal)
	var haveManifest, haveInfo bool
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errf(CodePackageInvalid, "package structure is damaged: %v", err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, errf(CodePackageInvalid, "unexpected entry type in package")
		}
		switch {
		case strings.HasPrefix(h.Name, "payload/"):
			hash := strings.TrimPrefix(h.Name, "payload/")
			if !remote.ValidHash(hash) {
				return nil, errf(CodePackageInvalid, "invalid payload name")
			}
			n, stored, err := r.storeObject(job, hash, tr)
			if err != nil {
				return nil, err
			}
			processed++
			prog.items(processed, objectsTotal)
			if stored {
				res.NewObjects++
				res.NewObjectBytes += n
			}
		case h.Name == "manifest.jsonl" && !haveManifest:
			prog.step(IngestStepManifest)
			if err := r.writeManifest(ctx, filepath.Join(pending, "manifest.sqlite"), tr, res, prog); err != nil {
				return nil, err
			}
			haveManifest = true
		case h.Name == "run.json" && !haveInfo:
			raw, err := io.ReadAll(io.LimitReader(tr, 16<<20))
			if err != nil || json.Unmarshal(raw, &res.Info) != nil {
				return nil, errf(CodePackageInvalid, "run information is damaged")
			}
			haveInfo = true
		default:
			return nil, errf(CodePackageInvalid, "unexpected file %q in package", h.Name)
		}
	}
	if !haveManifest || !haveInfo {
		return nil, errf(CodePackageInvalid, "package is incomplete")
	}
	if res.Info.JobID != job || res.Info.RunID != expectRun {
		return nil, errf(CodePackageInvalid, "package belongs to another job or run")
	}
	// Durability: objects are written without a sync each (one fsync per
	// file made large runs take hours on HDD or network storage); one sync
	// of the whole file system makes them durable before the restore point
	// is committed below.
	prog.step(IngestStepSync)
	if err := syncFS(r.JobDir(job)); err != nil {
		return nil, err
	}
	// Referential integrity: every referenced object must exist now.
	prog.step(IngestStepVerify)
	if err := r.checkReferences(ctx, job, filepath.Join(pending, "manifest.sqlite"), prog); err != nil {
		return nil, err
	}
	res.Duration = time.Since(started)
	meta, _ := json.MarshalIndent(map[string]any{"restore_point_id": rp, "job_id": job, "run_id": expectRun,
		"remote_run_id": res.Info.RunID, "transfer_type": res.Info.TransferType, "plan_hash": res.Info.PlanHash,
		"created_at": res.Info.CreatedAt, "format_version": 1}, "", "  ")
	stats, _ := json.MarshalIndent(map[string]any{"files": res.Files, "entries": res.Entries, "logical_bytes": res.LogicalBytes,
		"new_objects": res.NewObjects, "new_object_bytes": res.NewObjectBytes, "remote": res.Info.Status}, "", "  ")
	for name, data := range map[string][]byte{"metadata.json": meta, "statistics.json": stats} {
		if err := writeSync(filepath.Join(pending, name), data); err != nil {
			return nil, err
		}
	}
	final := r.RestorePointDir(job, rp)
	if err := os.Rename(pending, final); err != nil {
		return nil, err
	}
	syncDir(filepath.Dir(final))
	ok = true
	return res, nil
}

// storeObject writes a payload object after verifying its hash.
func (r *Repo) storeObject(job, hash string, src io.Reader) (int64, bool, error) {
	final := r.ObjectPath(job, hash)
	h := sha256.New()
	// An existing object is kept if it is intact; a damaged one is replaced
	// by the incoming copy.
	if _, err := os.Stat(final); err == nil && r.objectIntact(job, hash) {
		n, err := io.Copy(h, src)
		if err != nil {
			return 0, false, err
		}
		if hex.EncodeToString(h.Sum(nil)) != hash {
			return 0, false, errf(CodeObjectMismatch, "payload %s does not match its hash", hash[:12])
		}
		return n, false, nil
	}
	tmp, err := os.CreateTemp(filepath.Join(r.JobDir(job), "objects", "tmp"), "obj-")
	if err != nil {
		return 0, false, err
	}
	defer os.Remove(tmp.Name())
	var key []byte
	if r.keys != nil {
		if key, err = r.keys.JobKey(job); err != nil {
			tmp.Close()
			return 0, false, err
		}
	}
	var n int64
	if key != nil {
		var ew *encWriter
		if ew, err = newEncWriter(tmp, key, hash); err == nil {
			if n, err = io.Copy(io.MultiWriter(ew, h), src); err == nil {
				err = ew.Close()
			}
		}
	} else {
		n, err = io.Copy(io.MultiWriter(tmp, h), src)
	}
	tmp.Close()
	if err != nil {
		if isNoSpace(err) {
			return 0, false, errf(CodeRepositoryFull, "the repository is full")
		}
		return 0, false, err
	}
	if hex.EncodeToString(h.Sum(nil)) != hash {
		return 0, false, errf(CodeObjectMismatch, "payload %s does not match its hash", hash[:12])
	}
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return 0, false, err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return 0, false, err
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		return 0, false, err
	}
	return n, true, nil
}

func isNoSpace(err error) bool { return err != nil && strings.Contains(err.Error(), "no space left") }

func openManifest(p string, readOnly bool) (*sql.DB, error) {
	dsn := "file:" + p + "?_pragma=journal_mode(OFF)&_pragma=synchronous(OFF)"
	if readOnly {
		dsn = "file:" + p + "?mode=ro&_pragma=query_only(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// OpenManifest opens a restore point manifest read-only.
func (r *Repo) OpenManifest(job, rp string) (*sql.DB, error) {
	return openManifest(r.ManifestPath(job, rp), true)
}

func validEntry(e *remote.Entry) bool {
	if !strings.HasPrefix(e.Path, "/") || path.Clean(e.Path) != e.Path || strings.ContainsRune(e.Path, 0) || !remote.ValidUUID(e.SourceID) {
		return false
	}
	switch e.Type {
	case "file":
		return remote.ValidHash(e.Hash) && e.Size >= 0
	case "dir", "symlink":
		return e.Hash == ""
	}
	return false
}

// writeManifest converts the JSON Lines manifest into manifest.sqlite.
func (r *Repo) writeManifest(ctx context.Context, p string, src io.Reader, res *IngestResult, prog *IngestProgress) error {
	db, err := openManifest(p, false)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, manifestSchema); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO entries (path, source_id, type, size, mtime_ns, mode, uid, gid, username, groupname,
		symlink_target, content_hash, acl_json, xattrs_json, hardlink_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	dec := json.NewDecoder(src)
	for {
		var e remote.Entry
		if err := dec.Decode(&e); err == io.EOF {
			break
		} else if err != nil {
			return errf(CodePackageInvalid, "manifest is damaged: %v", err)
		}
		if !validEntry(&e) {
			return errf(CodePackageInvalid, "manifest contains an invalid entry")
		}
		var acl, xattrs any
		if len(e.Xattrs) > 0 {
			raw, _ := json.Marshal(e.Xattrs)
			xattrs = string(raw)
			aclOnly := map[string][]byte{}
			for k, v := range e.Xattrs {
				if strings.HasPrefix(k, "system.posix_acl_") {
					aclOnly[k] = v
				}
			}
			if len(aclOnly) > 0 {
				raw, _ := json.Marshal(aclOnly)
				acl = string(raw)
			}
		}
		var hash, link, hl any
		if e.Hash != "" {
			hash = e.Hash
		}
		if e.Type == "symlink" {
			link = e.Link
		}
		if e.Hardlink != "" {
			hl = e.Hardlink
		}
		if _, err := stmt.ExecContext(ctx, e.Path, e.SourceID, e.Type, e.Size, e.MtimeNs, e.Mode, e.UID, e.GID, e.User, e.Group,
			link, hash, acl, xattrs, hl); err != nil {
			return errf(CodePackageInvalid, "manifest entry %s cannot be stored: %v", e.Path, err)
		}
		res.Entries++
		if res.Entries%1000 == 0 {
			prog.items(res.Entries, 0)
		}
		if e.Type == "file" {
			res.Files++
			res.LogicalBytes += e.Size
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('format_version', '1')`); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Repo) checkReferences(ctx context.Context, job, manifest string, prog *IngestProgress) error {
	db, err := openManifest(manifest, true)
	if err != nil {
		return err
	}
	defer db.Close()
	var total int64
	if prog != nil {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT content_hash) FROM entries WHERE content_hash IS NOT NULL`).Scan(&total); err != nil {
			return err
		}
		prog.items(0, total)
	}
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT content_hash FROM entries WHERE content_hash IS NOT NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var checked int64
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return err
		}
		if checked++; checked%500 == 0 || checked == total {
			prog.items(checked, total)
		}
		if !r.HasObject(job, h) {
			return errf(CodeMissingObject, "object %s referenced by the manifest is missing", h[:12])
		}
	}
	return rows.Err()
}

// DeleteRestorePoint removes the manifest directory of a restore point.
// Objects are removed by GarbageCollect.
func (r *Repo) DeleteRestorePoint(job, rp string) error {
	if !remote.ValidUUID(rp) {
		return errors.New("invalid restore point id")
	}
	return os.RemoveAll(r.RestorePointDir(job, rp))
}

// GCResult reports what garbage collection removed.
type GCResult struct {
	Removed      int64 `json:"removed_objects"`
	RemovedBytes int64 `json:"removed_bytes"`
	Kept         int64 `json:"kept_objects"`
}

// GarbageCollect removes objects not referenced by any of the given
// restore points. On any read error of a manifest
// nothing is deleted: when in doubt, keep.
func (r *Repo) GarbageCollect(ctx context.Context, job string, keep []string) (*GCResult, error) {
	referenced := map[string]bool{}
	for _, rp := range keep {
		db, err := r.OpenManifest(job, rp)
		if err != nil {
			return nil, err
		}
		rows, err := db.QueryContext(ctx, `SELECT DISTINCT content_hash FROM entries WHERE content_hash IS NOT NULL`)
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("manifest of %s cannot be read, GC aborted: %w", rp, err)
		}
		for rows.Next() {
			var h string
			rows.Scan(&h)
			referenced[h] = true
		}
		err = rows.Err()
		rows.Close()
		db.Close()
		if err != nil {
			return nil, err
		}
	}
	res := &GCResult{}
	base := filepath.Join(r.JobDir(job), "objects", "sha256")
	err := filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() || !remote.ValidHash(d.Name()) {
			return nil
		}
		if referenced[d.Name()] {
			res.Kept++
			return nil
		}
		info, err := d.Info()
		if err == nil {
			res.RemovedBytes += info.Size()
		}
		if err := os.Remove(p); err == nil {
			res.Removed++
		}
		return nil
	})
	os.RemoveAll(filepath.Join(r.JobDir(job), "objects", "tmp"))
	return res, err
}

// Usage returns the physical size of a job's repository.
func (r *Repo) Usage(job string) int64 {
	var total int64
	filepath.WalkDir(r.JobDir(job), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

// DeleteJob removes all repository data of a job.
func (r *Repo) DeleteJob(job string) error {
	if !remote.ValidUUID(job) {
		return errors.New("invalid job id")
	}
	return os.RemoveAll(r.JobDir(job))
}

// CleanupPending removes restore points that were not committed (after a
// crash) and stale partial downloads.
func (r *Repo) CleanupPending() {
	jobs, _ := os.ReadDir(filepath.Join(r.root, "jobs"))
	for _, j := range jobs {
		os.RemoveAll(filepath.Join(r.root, "jobs", j.Name(), "restore-points", ".pending"))
		os.RemoveAll(filepath.Join(r.root, "jobs", j.Name(), "objects", "tmp"))
	}
	temps, _ := os.ReadDir(filepath.Join(r.root, "temp"))
	for _, t := range temps {
		if info, err := t.Info(); err == nil && time.Since(info.ModTime()) > remote.PendingTTL {
			os.Remove(filepath.Join(r.root, "temp", t.Name()))
		}
	}
}

func writeSync(p string, data []byte) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// syncFS flushes all written data of the file system that holds p.
func syncFS(p string) error {
	d, err := os.Open(p)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := unix.Syncfs(int(d.Fd())); err != nil {
		syscall.Sync()
	}
	return nil
}

func syncDir(p string) {
	if d, err := os.Open(p); err == nil {
		d.Sync()
		d.Close()
	}
}

func (r *Repo) objectIntact(job, hash string) bool {
	sum, _, err := r.hashObject(job, hash)
	return err == nil && sum == hash
}

// Measurement is the space the repository really occupies on disk
// (allocated blocks, like du), split by purpose.
type Measurement struct {
	Total   int64            `json:"total_bytes"`
	Jobs    map[string]int64 `json:"-"`
	Exports int64            `json:"exports_bytes"`
	Temp    int64            `json:"temp_bytes"`
	Other   int64            `json:"other_bytes"`
}

// allocated returns the disk space used by a file (sparse files count
// only their allocated blocks).
func allocated(info os.FileInfo) int64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return info.Size()
}

// Measure walks the repository once and sums the allocated space.
func (r *Repo) Measure() Measurement {
	m := Measurement{Jobs: map[string]int64{}}
	jobsDir := filepath.Join(r.root, "jobs") + string(os.PathSeparator)
	filepath.WalkDir(r.root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		n := allocated(info)
		m.Total += n
		rel := strings.TrimPrefix(p, r.root)
		switch {
		case strings.HasPrefix(p, jobsDir):
			parts := strings.SplitN(strings.TrimPrefix(p, jobsDir), string(os.PathSeparator), 3)
			if len(parts) >= 2 && parts[1] == "exports" {
				m.Exports += n
			} else {
				m.Jobs[parts[0]] += n
			}
		case strings.HasPrefix(rel, "/temp"):
			m.Temp += n
		default:
			m.Other += n
		}
		return nil
	})
	return m
}

// DirAllocated sums the allocated space below dir, skipping skip.
func DirAllocated(dir, skip string) int64 {
	var total int64
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if skip != "" && p == skip {
			return filepath.SkipDir
		}
		if info, err := d.Info(); err == nil {
			total += allocated(info)
		}
		return nil
	})
	return total
}
