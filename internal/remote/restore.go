package remote

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

// Error codes of the restore.
const (
	CodeRestoreInvalid = "RESTORE_PACKAGE_INVALID"
	CodeRestoreFailed  = "RESTORE_FAILED"
	CodeNoSpace        = "REMOTE_DISK_FULL"
)

// TestRestoreRoot is the only alternate root that is removed after a test
// restore.
const TestRestoreRoot = "/var/tmp/cloud-backup-manager-restore-test"

// RestoreOptions are chosen in the restore wizard.
type RestoreOptions struct {
	AlternateRoot  string          `json:"alternate_root"` // "" = original paths
	Conflict       string          `json:"conflict"`       // overwrite, skip, rename
	Mirror         bool            `json:"mirror"`
	MirrorRoots    []string        `json:"mirror_roots"`
	Verify         string          `json:"verify"` // full, sample, none
	CleanupAfter   bool            `json:"cleanup_after"`
	StopContainers []string        `json:"stop_containers"`
	StopProject    string          `json:"stop_project"`
	StopProjects   []string        `json:"stop_projects,omitempty"`
	Volumes        []RestoreVolume `json:"volumes"`
	StartCompose   []ComposeStart  `json:"start_compose"`
}

// ComposeStart describes a compose project to start after the restore.
type ComposeStart struct {
	Project    string   `json:"project"`
	WorkingDir string   `json:"working_dir"`
	Files      []string `json:"files"`
}

// RestoreVolume is a Docker named volume that may be recreated.
type RestoreVolume struct {
	Name       string `json:"name"`
	Mountpoint string `json:"mountpoint"`
}

// RestorePlan is restore.json inside the restore package.
type RestorePlan struct {
	Format    int            `json:"format"`
	RestoreID string         `json:"restore_id"`
	Options   RestoreOptions `json:"options"`
}

// RestorePreview is the dry-run result.
type RestorePreview struct {
	FilesCreate      int64    `json:"files_create"`
	FilesOverwrite   int64    `json:"files_overwrite"`
	FilesSkip        int64    `json:"files_skip"`
	FilesRename      int64    `json:"files_rename"`
	DirsCreate       int64    `json:"dirs_create"`
	Symlinks         int64    `json:"symlinks"`
	TotalBytes       int64    `json:"total_bytes"`
	MirrorDeletes    int64    `json:"mirror_deletes"`
	UnknownUIDs      []uint32 `json:"unknown_uids"`
	UnknownGIDs      []uint32 `json:"unknown_gids"`
	TargetFreeBytes  uint64   `json:"target_free_bytes"`
	StagingFreeBytes uint64   `json:"staging_free_bytes"`
	Containers       []string `json:"containers"`
	DockerAvailable  bool     `json:"docker_available"`
	Warnings         []string `json:"warnings"`
}

// RestoreResult reports an applied restore.
type RestoreResult struct {
	RestorePreview
	Written        int64    `json:"written"`
	Skipped        int64    `json:"skipped"`
	Renamed        int64    `json:"renamed"`
	Hardlinks      int64    `json:"hardlinks"`
	Deleted        int64    `json:"deleted"`
	Failed         int64    `json:"failed"`
	VerifiedFiles  int64    `json:"verified_files"`
	VerifyFailures int64    `json:"verify_failures"`
	Cleaned        bool     `json:"cleaned"`
	ComposeStarted []string `json:"compose_started"`
	Errors         []string `json:"errors"`
}

func (e Env) restoreDir(id string) string { return filepath.Join(e.stagingDir(), "restore-"+id) }

// restoreInit creates the staging area and a key pair whose private half
// never leaves the server. The central application encrypts the package to
// the returned recipient.
func (e Env) restoreInit(id string) (any, error) {
	dir := e.restoreDir(id)
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, Errf(CodeIO, "cannot create restore staging: %v", err)
	}
	ident, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "identity"), []byte(ident.String()), 0o600); err != nil {
		return nil, Errf(CodeIO, "cannot store the restore key: %v", err)
	}
	return map[string]any{"recipient": ident.Recipient().String(), "staging_free_bytes": freeBytes(dir)}, nil
}

func (e Env) restoreCleanup(id string) (any, error) {
	// Test data of a canceled or failed test restore. Only paths below the
	// test restore root are ever removed here.
	if raw, err := os.ReadFile(filepath.Join(e.restoreDir(id), "test-root")); err == nil {
		root := path.Clean(strings.TrimSpace(string(raw)))
		if strings.HasPrefix(root, TestRestoreRoot+"/") && !strings.Contains(strings.TrimPrefix(root, TestRestoreRoot+"/"), "/") {
			os.RemoveAll(e.path(root))
		}
	}
	if err := os.RemoveAll(e.restoreDir(id)); err != nil {
		return nil, Errf(CodeIO, "cannot remove restore staging: %v", err)
	}
	return map[string]any{"restore_id": id, "removed": true}, nil
}

// importPackage copies the uploaded package into the root-owned staging
// area, verifies the SHA-256 passed by the central application on that
// copy (the upload itself is writable by the SSH user) and removes the
// upload.
func (e Env) importPackage(id, upload, want string) (string, error) {
	st, err := os.Lstat(upload)
	if err != nil || !st.Mode().IsRegular() {
		return "", Errf(CodeRestoreInvalid, "the uploaded package is missing or not a regular file")
	}
	dst := filepath.Join(e.restoreDir(id), "package.age")
	in, err := os.Open(upload)
	if err != nil {
		return "", Errf(CodeRestoreInvalid, "cannot read the uploaded package: %v", err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", Errf(CodeIO, "cannot copy the package: %v", err)
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if err == nil {
		err = out.Sync()
	}
	out.Close()
	if err != nil {
		os.Remove(dst)
		if errors.Is(err, syscall.ENOSPC) {
			return "", Errf(CodeNoSpace, "not enough space in the helper staging area")
		}
		return "", Errf(CodeIO, "cannot copy the package: %v", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		os.Remove(dst)
		return "", Errf(CodeRestoreInvalid, "the package checksum does not match")
	}
	os.Remove(upload)
	return dst, nil
}

type restoreEntry struct {
	Entry
	target string
}

// readPackage decrypts the package; objects are written to the staging
// area (hash verified) unless metadataOnly.
func (e Env) readPackage(id, pkg string, metadataOnly bool) (*RestorePlan, []restoreEntry, error) {
	raw, err := os.ReadFile(filepath.Join(e.restoreDir(id), "identity"))
	if err != nil {
		return nil, nil, Errf(CodeRestoreInvalid, "restore was not initialized")
	}
	ident, err := age.ParseX25519Identity(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, nil, Errf(CodeRestoreInvalid, "restore key is damaged")
	}
	f, err := os.Open(pkg)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	ar, err := age.Decrypt(f, ident)
	if err != nil {
		return nil, nil, Errf(CodeRestoreInvalid, "the package cannot be decrypted")
	}
	zr, err := zstd.NewReader(ar)
	if err != nil {
		return nil, nil, Errf(CodeRestoreInvalid, "the package is not compressed correctly")
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	var plan *RestorePlan
	var entries []restoreEntry
	objDir := filepath.Join(e.restoreDir(id), "objects")
	os.MkdirAll(objDir, 0o700)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, Errf(CodeRestoreInvalid, "the package is damaged: %v", err)
		}
		// Archive entry names never decide where data goes:
		// only these fixed names are accepted.
		switch {
		case h.Name == "restore.json" && plan == nil:
			var p RestorePlan
			if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&p); err != nil || p.Format != 1 || p.RestoreID != id {
				return nil, nil, Errf(CodeRestoreInvalid, "restore plan is invalid")
			}
			if err := p.Options.validate(); err != nil {
				return nil, nil, Errf(CodeRestoreInvalid, "restore options are invalid: %v", err)
			}
			plan = &p
		case h.Name == "entries.jsonl" && plan != nil && entries == nil:
			entries = []restoreEntry{}
			dec := json.NewDecoder(tr)
			for {
				var en Entry
				if err := dec.Decode(&en); err == io.EOF {
					break
				} else if err != nil {
					return nil, nil, Errf(CodeRestoreInvalid, "entry list is damaged")
				}
				target, err := restoreTarget(plan.Options.AlternateRoot, &en)
				if err != nil {
					return nil, nil, Errf(CodeRestoreInvalid, "%v", err)
				}
				entries = append(entries, restoreEntry{Entry: en, target: target})
			}
		case strings.HasPrefix(h.Name, "objects/") && entries != nil:
			if metadataOnly {
				return nil, nil, Errf(CodeRestoreInvalid, "unexpected objects in a preview package")
			}
			hash := strings.TrimPrefix(h.Name, "objects/")
			if !ValidHash(hash) || h.Typeflag != tar.TypeReg {
				return nil, nil, Errf(CodeRestoreInvalid, "invalid object in package")
			}
			if err := storeRestoreObject(objDir, hash, tr); err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, Errf(CodeRestoreInvalid, "unexpected entry %q in package", h.Name)
		}
	}
	if plan == nil || entries == nil {
		return nil, nil, Errf(CodeRestoreInvalid, "the package is incomplete")
	}
	return plan, entries, nil
}

func storeRestoreObject(dir, hash string, r io.Reader) error {
	dst := filepath.Join(dir, hash)
	f, err := os.OpenFile(dst+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), r)
	f.Close()
	if err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return Errf(CodeNoSpace, "not enough space in the helper staging area")
		}
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != hash {
		os.Remove(dst + ".tmp")
		return Errf(CodeRestoreInvalid, "object %s is damaged", hash[:12])
	}
	return os.Rename(dst+".tmp", dst)
}

func (o *RestoreOptions) validate() error {
	if o.AlternateRoot != "" {
		if !strings.HasPrefix(o.AlternateRoot, "/") || path.Clean(o.AlternateRoot) != o.AlternateRoot || o.AlternateRoot == "/" || ExcludedBySystem(o.AlternateRoot) {
			return errors.New("invalid alternate root")
		}
	}
	switch o.Conflict {
	case "overwrite", "skip", "rename":
	default:
		return errors.New("invalid conflict policy")
	}
	switch o.Verify {
	case "full", "sample", "none":
	default:
		return errors.New("invalid verify mode")
	}
	if o.CleanupAfter && !strings.HasPrefix(o.AlternateRoot, TestRestoreRoot+"/") {
		return errors.New("cleanup is only allowed below the test restore root")
	}
	for _, r := range o.MirrorRoots {
		if ValidSourcePath(r) != nil || r == "/" {
			return errors.New("invalid mirror root")
		}
	}
	for _, n := range o.StopContainers {
		if !ValidContainerName(n) {
			return errors.New("invalid container name")
		}
	}
	if o.StopProject != "" && !ValidProjectName(o.StopProject) {
		return errors.New("invalid project name")
	}
	for _, p := range o.StopProjects {
		if !ValidProjectName(p) {
			return errors.New("invalid project name")
		}
	}
	for _, v := range o.Volumes {
		if !ValidContainerName(v.Name) || ValidSourcePath(v.Mountpoint) != nil {
			return errors.New("invalid volume")
		}
	}
	for _, c := range o.StartCompose {
		if !ValidProjectName(c.Project) || ValidSourcePath(c.WorkingDir) != nil || len(c.Files) == 0 {
			return errors.New("invalid compose project")
		}
		for _, f := range c.Files {
			if ValidSourcePath(f) != nil {
				return errors.New("invalid compose file")
			}
		}
	}
	return nil
}

// restoreTarget computes the destination only from the verified manifest
// path and the plan.
func restoreTarget(root string, en *Entry) (string, error) {
	p := en.Path
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("invalid path %q", p)
	}
	if ExcludedBySystem(p) {
		return "", fmt.Errorf("path %q lies in a system area", p)
	}
	switch en.Type {
	case "file":
		if !ValidHash(en.Hash) {
			return "", fmt.Errorf("file %q has no valid hash", p)
		}
	case "dir", "symlink":
	default:
		return "", fmt.Errorf("unsupported type for %q", p)
	}
	if root == "" {
		return p, nil
	}
	return root + p, nil
}

// restoreRun implements restore (preview or apply).
func (e Env) restoreRun(id, upload, sum, mode string) (any, error) {
	pkg, err := e.importPackage(id, upload, sum)
	if err != nil {
		return nil, err
	}
	plan, entries, err := e.readPackage(id, pkg, mode == "preview")
	os.Remove(pkg)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].target < entries[j].target })
	if mode == "preview" {
		return e.restorePreview(plan, entries), nil
	}
	return e.restoreApply(id, plan, entries), nil
}

func exists(p string) (fs.FileInfo, bool) {
	st, err := os.Lstat(p)
	return st, err == nil
}

func (e Env) restorePreview(plan *RestorePlan, entries []restoreEntry) *RestorePreview {
	pv := &RestorePreview{UnknownUIDs: []uint32{}, UnknownGIDs: []uint32{}, Containers: []string{}, Warnings: []string{}}
	uids, gids := map[uint32]bool{}, map[uint32]bool{}
	for _, en := range entries {
		st, ok := exists(en.target)
		switch en.Type {
		case "dir":
			if !ok {
				pv.DirsCreate++
			}
		case "symlink":
			pv.Symlinks++
		case "file":
			pv.TotalBytes += en.Size
			switch {
			case !ok:
				pv.FilesCreate++
			case st.IsDir():
				pv.FilesSkip++
				pv.warn("%s exists as a directory and is skipped", en.target)
			case plan.Options.Conflict == "skip":
				pv.FilesSkip++
			case plan.Options.Conflict == "rename":
				pv.FilesRename++
			default:
				pv.FilesOverwrite++
			}
		}
		uids[en.UID], gids[en.GID] = true, true
	}
	// Numeric IDs are kept; unknown ones are reported.
	for id := range uids {
		if _, err := user.LookupId(strconv.FormatUint(uint64(id), 10)); err != nil {
			pv.UnknownUIDs = append(pv.UnknownUIDs, id)
		}
	}
	for id := range gids {
		if _, err := user.LookupGroupId(strconv.FormatUint(uint64(id), 10)); err != nil {
			pv.UnknownGIDs = append(pv.UnknownGIDs, id)
		}
	}
	sort.Slice(pv.UnknownUIDs, func(i, j int) bool { return pv.UnknownUIDs[i] < pv.UnknownUIDs[j] })
	sort.Slice(pv.UnknownGIDs, func(i, j int) bool { return pv.UnknownGIDs[i] < pv.UnknownGIDs[j] })
	if len(entries) > 0 {
		pv.TargetFreeBytes = freeBytes(existingParent(entries[0].target))
	}
	pv.StagingFreeBytes = freeBytes(e.stagingDir())
	if plan.Options.Mirror {
		pv.MirrorDeletes = int64(len(e.mirrorCandidates(plan, entries)))
	}
	if _, err := e.dockerBin(); err == nil {
		pv.DockerAvailable = true
	}
	pv.Containers = append(pv.Containers, plan.Options.StopContainers...)
	if plan.Options.StopProject != "" {
		pv.Containers = append(pv.Containers, "project:"+plan.Options.StopProject)
	}
	for _, p := range plan.Options.StopProjects {
		pv.Containers = append(pv.Containers, "project:"+p)
	}
	return pv
}

func (pv *RestorePreview) warn(format string, args ...any) {
	if len(pv.Warnings) < 100 {
		pv.Warnings = append(pv.Warnings, fmt.Sprintf(format, args...))
	}
}

func existingParent(p string) string {
	for p != "/" && p != "." {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		p = filepath.Dir(p)
	}
	return "/"
}

// mirrorCandidates lists current paths inside the mirror roots that are
// not part of the restore point. Symlinks are not followed.
func (e Env) mirrorCandidates(plan *RestorePlan, entries []restoreEntry) []string {
	want := make(map[string]bool, len(entries))
	for _, en := range entries {
		want[en.target] = true
	}
	var out []string
	for _, root := range plan.Options.MirrorRoots {
		troot := plan.Options.AlternateRoot + root
		filepath.WalkDir(troot, func(p string, d fs.DirEntry, err error) error {
			if err != nil || p == troot {
				return nil
			}
			if ExcludedBySystem(strings.TrimPrefix(p, plan.Options.AlternateRoot)) {
				return filepath.SkipDir
			}
			if !want[p] {
				out = append(out, p)
				if d.IsDir() {
					return filepath.SkipDir
				}
			}
			return nil
		})
	}
	return out
}

type restorer struct {
	env      Env
	plan     *RestorePlan
	res      *RestoreResult
	objects  string
	symlinks map[string]bool // symlinks created by this restore
	links    map[string]string
	skipped  map[string]bool // existing paths kept by the conflict policy
}

func (r *restorer) fail(format string, args ...any) {
	r.res.Failed++
	if len(r.res.Errors) < 200 {
		r.res.Errors = append(r.res.Errors, fmt.Sprintf(format, args...))
	}
}

// parentsSafe refuses to write below a symlink created by this restore,
// which could otherwise redirect writes outside the restored tree.
func (r *restorer) parentsSafe(target string) bool {
	for p := filepath.Dir(target); p != "/" && p != "."; p = filepath.Dir(p) {
		if r.symlinks[p] {
			return false
		}
	}
	return true
}

func (e Env) restoreApply(id string, plan *RestorePlan, entries []restoreEntry) *RestoreResult {
	res := &RestoreResult{RestorePreview: *e.restorePreview(plan, entries), Errors: []string{}}
	r := &restorer{env: e, plan: plan, res: res, objects: filepath.Join(e.restoreDir(id), "objects"), symlinks: map[string]bool{},
		links: map[string]string{}, skipped: map[string]bool{}}
	// A test restore remembers its target so that restore-cleanup can remove
	// partly written test data when the restore is canceled or fails.
	if plan.Options.CleanupAfter && strings.HasPrefix(plan.Options.AlternateRoot, TestRestoreRoot+"/") {
		os.WriteFile(filepath.Join(e.restoreDir(id), "test-root"), []byte(plan.Options.AlternateRoot), 0o600)
	}
	// Stop affected containers; they are started again in every case.
	restart := r.stopContainers()
	defer restart()
	r.createVolumes()

	// Order of: directories, files, symlinks, hardlinks, then
	// ownership, mode, ACL/xattrs and times (directories last).
	for _, en := range entries {
		if en.Type == "dir" {
			r.dir(en)
		}
	}
	for _, en := range entries {
		if en.Type == "file" {
			r.file(en)
		}
	}
	for _, en := range entries {
		if en.Type == "symlink" {
			r.symlink(en)
		}
	}
	for i := len(entries) - 1; i >= 0; i-- {
		r.metadata(entries[i])
	}
	if plan.Options.Mirror {
		for _, p := range e.mirrorCandidates(plan, entries) {
			if err := os.RemoveAll(p); err != nil {
				r.fail("cannot remove %s: %v", p, err)
			} else {
				res.Deleted++
			}
		}
	}
	restart()
	restart = func() {}
	r.startCompose()
	r.verify(entries)
	if plan.Options.CleanupAfter {
		if err := os.RemoveAll(plan.Options.AlternateRoot); err == nil {
			res.Cleaned = true
		}
	}
	return res
}

func (r *restorer) stopContainers() func() {
	o := r.plan.Options
	projects := o.StopProjects
	if o.StopProject != "" {
		projects = append(projects, o.StopProject)
	}
	if len(o.StopContainers) == 0 && len(projects) == 0 {
		return func() {}
	}
	e := r.env
	ctx := context.Background()
	var ids []string
	for _, n := range o.StopContainers {
		out, err := e.docker(ctx, time.Minute, "ps", "-q", "--no-trunc", "--filter", "name=^/"+n+"$")
		if err == nil {
			ids = append(ids, strings.Fields(string(out))...)
		}
	}
	for _, p := range projects {
		if out, err := e.docker(ctx, time.Minute, "ps", "-q", "--no-trunc", "--filter", "label=com.docker.compose.project="+p); err == nil {
			ids = append(ids, strings.Fields(string(out))...)
		}
	}
	seen := map[string]bool{}
	uniq := ids[:0]
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	ids = uniq
	var stopped []string
	for _, id := range ids {
		if !containerIDPattern.MatchString(id) {
			continue
		}
		if _, err := e.docker(ctx, 5*time.Minute, "stop", "--time", "120", id); err != nil {
			r.fail("container %s could not be stopped", id[:12])
			continue
		}
		stopped = append(stopped, id)
	}
	done := false
	return func() {
		if done {
			return
		}
		done = true
		for _, id := range stopped {
			if _, err := e.docker(ctx, 2*time.Minute, "start", id); err != nil {
				r.fail("container %s could not be started again", id[:12])
			}
		}
	}
}

// createVolumes recreates missing local named volumes.
func (r *restorer) createVolumes() {
	if r.plan.Options.AlternateRoot != "" {
		return
	}
	for _, v := range r.plan.Options.Volumes {
		if _, err := os.Stat(v.Mountpoint); err == nil {
			continue
		}
		if _, err := r.env.docker(context.Background(), time.Minute, "volume", "create", v.Name); err != nil {
			r.res.warn("volume %s could not be created; its files are restored to the path only", v.Name)
		}
	}
}

func (r *restorer) dir(en restoreEntry) {
	st, ok := exists(en.target)
	if ok && st.IsDir() {
		return
	}
	if !r.parentsSafe(en.target) {
		r.fail("%s lies below a restored symlink and is skipped", en.target)
		return
	}
	if ok {
		if r.plan.Options.Conflict != "overwrite" {
			r.fail("%s exists and is not a directory", en.target)
			return
		}
		os.Remove(en.target)
	}
	if err := os.MkdirAll(en.target, 0o700); err != nil {
		r.fail("cannot create %s: %v", en.target, err)
	}
}

func (r *restorer) file(en restoreEntry) {
	if !r.parentsSafe(en.target) {
		r.fail("%s lies below a restored symlink and is skipped", en.target)
		return
	}
	st, ok := exists(en.target)
	if ok {
		switch {
		case st.IsDir():
			r.fail("%s exists as a directory", en.target)
			return
		case r.plan.Options.Conflict == "skip":
			r.res.Skipped++
			r.skipped[en.target] = true
			return
		case r.plan.Options.Conflict == "rename":
			if err := os.Rename(en.target, en.target+".cbm-restore-"+time.Now().UTC().Format("20060102T150405")); err != nil {
				r.fail("cannot rename %s: %v", en.target, err)
				return
			}
			r.res.Renamed++
		}
	}
	if err := os.MkdirAll(filepath.Dir(en.target), 0o755); err != nil {
		r.fail("cannot create parent of %s: %v", en.target, err)
		return
	}
	// Hardlinks: link to the first restored member of the group.
	if en.Hardlink != "" {
		if first, ok := r.links[en.Hardlink]; ok {
			os.Remove(en.target)
			if err := os.Link(first, en.target); err == nil {
				r.res.Hardlinks++
				return
			}
		}
	}
	src, err := os.Open(filepath.Join(r.objects, en.Hash))
	if err != nil {
		r.fail("content of %s is missing from the package", en.target)
		return
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(en.target), ".cbm-restore-")
	if err != nil {
		r.fail("cannot write %s: %v", en.target, err)
		return
	}
	_, err = io.Copy(tmp, src)
	if err == nil {
		err = tmp.Sync()
	}
	tmp.Close()
	if err == nil {
		err = os.Rename(tmp.Name(), en.target)
	}
	if err != nil {
		os.Remove(tmp.Name())
		r.fail("cannot write %s: %v", en.target, err)
		return
	}
	r.res.Written++
	if en.Hardlink != "" {
		r.links[en.Hardlink] = en.target
	}
}

func (r *restorer) symlink(en restoreEntry) {
	if !r.parentsSafe(en.target) {
		r.fail("%s lies below a restored symlink and is skipped", en.target)
		return
	}
	if st, ok := exists(en.target); ok {
		if st.IsDir() || r.plan.Options.Conflict == "skip" {
			r.res.Skipped++
			r.skipped[en.target] = true
			return
		}
		if r.plan.Options.Conflict == "rename" {
			os.Rename(en.target, en.target+".cbm-restore-"+time.Now().UTC().Format("20060102T150405"))
		} else {
			os.Remove(en.target)
		}
	}
	os.MkdirAll(filepath.Dir(en.target), 0o755)
	if err := os.Symlink(en.Link, en.target); err != nil {
		r.fail("cannot create symlink %s: %v", en.target, err)
		return
	}
	r.symlinks[en.target] = true
}

// metadata restores ownership, mode, xattrs incl.
// POSIX ACLs and timestamps. Called in reverse path order so directory
// times are set after their content.
func (r *restorer) metadata(en restoreEntry) {
	st, ok := exists(en.target)
	if !ok || r.skipped[en.target] {
		return
	}
	if en.Type != "symlink" && !st.Mode().IsRegular() && !st.IsDir() {
		return
	}
	if err := os.Lchown(en.target, int(en.UID), int(en.GID)); err != nil {
		r.fail("cannot set owner of %s: %v", en.target, err)
	}
	if en.Type != "symlink" {
		mode := os.FileMode(en.Mode & 0o777)
		if en.Mode&syscall.S_ISUID != 0 {
			mode |= os.ModeSetuid
		}
		if en.Mode&syscall.S_ISGID != 0 {
			mode |= os.ModeSetgid
		}
		if en.Mode&syscall.S_ISVTX != 0 {
			mode |= os.ModeSticky
		}
		if err := os.Chmod(en.target, mode); err != nil {
			r.fail("cannot set mode of %s: %v", en.target, err)
		}
	}
	names := make([]string, 0, len(en.Xattrs))
	for k := range en.Xattrs {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if err := unix.Lsetxattr(en.target, k, en.Xattrs[k], 0); err != nil {
			r.res.warn("attribute %s of %s not restored: %v", k, en.target, err)
		}
	}
	ts := []unix.Timespec{unix.NsecToTimespec(en.MtimeNs), unix.NsecToTimespec(en.MtimeNs)}
	unix.UtimesNanoAt(unix.AT_FDCWD, en.target, ts, unix.AT_SYMLINK_NOFOLLOW)
}

// verify re-hashes restored files: all of them ("full"), or up to 2 GiB
// spread over the set ("sample"); sizes are always checked.
func (r *restorer) verify(entries []restoreEntry) {
	if r.plan.Options.Verify == "none" {
		return
	}
	const budget = 2 << 30
	var files []restoreEntry
	for _, en := range entries {
		if en.Type == "file" {
			files = append(files, en)
		}
	}
	step := 1
	if r.plan.Options.Verify == "sample" && r.res.TotalBytes > budget {
		step = int(r.res.TotalBytes/budget) + 1
	}
	for i, en := range files {
		st, err := os.Stat(en.target)
		if err != nil || st.Size() != en.Size {
			if r.plan.Options.Conflict == "skip" && err == nil {
				continue // existing file was kept on purpose
			}
			r.res.VerifyFailures++
			continue
		}
		if i%step != 0 {
			continue
		}
		f, err := os.Open(en.target)
		if err != nil {
			r.res.VerifyFailures++
			continue
		}
		h := sha256.New()
		io.Copy(h, bufio.NewReader(f))
		f.Close()
		r.res.VerifiedFiles++
		if hex.EncodeToString(h.Sum(nil)) != en.Hash && r.plan.Options.Conflict != "skip" {
			r.res.VerifyFailures++
		}
	}
}

// startCompose starts compose projects after the files were restored. It
// does not install Docker; without Docker a warning is reported.
func (r *restorer) startCompose() {
	r.res.ComposeStarted = []string{}
	if r.plan.Options.AlternateRoot != "" || len(r.plan.Options.StartCompose) == 0 {
		return
	}
	if _, err := r.env.dockerBin(); err != nil {
		r.res.warn("Docker is not installed; compose projects were not started")
		return
	}
	for _, c := range r.plan.Options.StartCompose {
		args := []string{"compose", "-p", c.Project, "--project-directory", c.WorkingDir}
		for _, f := range c.Files {
			args = append(args, "-f", f)
		}
		args = append(args, "up", "-d")
		if _, err := r.env.docker(context.Background(), 15*time.Minute, args...); err != nil {
			r.fail("compose project %s could not be started: %v", c.Project, err)
			continue
		}
		r.res.ComposeStarted = append(r.res.ComposeStarted, c.Project)
	}
}
