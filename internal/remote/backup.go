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
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

// Additional error codes of the backup engine.
const (
	CodePlanMismatch   = "JOB_PLAN_MISMATCH"
	CodeJobRunning     = "JOB_ALREADY_RUNNING"
	CodeRunExists      = "RUN_ALREADY_EXISTS"
	CodeRunNotReady    = "RUN_NOT_READY"
	CodeRunActive      = "RUN_ACTIVE"
	CodeSourceMissing  = "SOURCE_MISSING"
	CodeFileUnstable   = "FILE_UNSTABLE"
	CodeCanceled       = "RUN_CANCELED"
	CodePackageInvalid = "PACKAGE_INVALID"
	// CodeRecipientMismatch: the recipient on the command line is not the
	// one pinned in the root-owned job definition.
	CodeRecipientMismatch = "JOB_RECIPIENT_MISMATCH"
)

// Run states reported by the helper.
const (
	RunScanning  = "scanning"
	RunReady     = "ready"
	RunFailed    = "failed"
	RunCanceled  = "canceled"
	RunCommitted = "committed"
)

// PendingTTL is how long an uncommitted run is kept.
const PendingTTL = 24 * time.Hour

// RunStatus is persisted in pending/<run>/status.json and returned by the
// status command.
type RunStatus struct {
	RunID          string `json:"run_id"`
	JobID          string `json:"job_id"`
	Status         string `json:"status"`
	TransferType   string `json:"transfer_type"` // full, incremental
	FilesScanned   int64  `json:"files_scanned"`
	ChangedFiles   int64  `json:"changed_files"`
	DeletedFiles   int64  `json:"deleted_files"`
	LogicalBytes   int64  `json:"logical_bytes"`
	ChangedBytes   int64  `json:"changed_bytes"`
	PayloadObjects int64  `json:"payload_objects"`
	// CurrentSource and CurrentPath tell where the scan is (a directory of
	// the source with that id) for the progress display.
	CurrentSource string    `json:"current_source,omitempty"`
	CurrentPath   string    `json:"current_path,omitempty"`
	PackageBytes  int64     `json:"package_bytes"`
	PackageSHA256 string    `json:"package_sha256,omitempty"`
	Warnings      []string  `json:"warnings"`
	Error         string    `json:"error,omitempty"`
	ErrorCode     string    `json:"error_code,omitempty"`
	StartedAt     time.Time `json:"started_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	ScanSeconds   float64   `json:"scan_seconds"`
	PID           int       `json:"pid"`
	// Consistency results.
	StoppedContainers int           `json:"stopped_containers,omitempty"`
	StartedContainers int           `json:"started_containers,omitempty"`
	Events            []StatusEvent `json:"events,omitempty"`
}

// StatusEvent is a notable step reported to the central timeline.
type StatusEvent struct {
	Code string `json:"code"`
	Name string `json:"name,omitempty"`
}

// PackageInfo is the run.json document inside the transport package.
type PackageInfo struct {
	RunID        string    `json:"run_id"`
	JobID        string    `json:"job_id"`
	PlanHash     string    `json:"plan_hash"`
	TransferType string    `json:"transfer_type"`
	BaseRunID    string    `json:"base_run_id,omitempty"`
	Status       RunStatus `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
}

var agePattern = regexp.MustCompile(`^age1[02-9ac-hj-np-z]{58}$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidRecipient accepts an age X25519 recipient (a public key only).
func ValidRecipient(s string) bool { return agePattern.MatchString(s) }

// ValidHash accepts a lower-case SHA-256 hex string.
func ValidHash(s string) bool { return hashPattern.MatchString(s) }

func validOffset(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n >= 0 && strconv.FormatInt(n, 10) == s
}

func (e Env) jobState(job string) string { return filepath.Join(e.stateJobs(), job) }
func (e Env) pendingDir(job, run string) string {
	return filepath.Join(e.jobState(job), "pending", run)
}

// loadPlan reads and validates the installed job definition and returns
// the plan together with the definition envelope. recipient must be the
// transport key pinned in the definition.
func (e Env) loadPlan(job, planHash, recipient string) (*Plan, *JobDefinition, error) {
	p := filepath.Join(e.jobsDir(), job+".json")
	if e.fileCheck("job", ConfigDir+"/jobs/"+job+".json", false, 0o600).Status != "ok" {
		return nil, nil, Errf(CodeJobNotFound, "job %s is not installed on this server", job)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, nil, Errf(CodeJobNotFound, "job %s cannot be read", job)
	}
	var def JobDefinition
	if err := json.Unmarshal(raw, &def); err != nil {
		return nil, nil, Errf(CodeInvalidJob, "job definition is damaged")
	}
	if def.PlanHash != planHash || sha256Hex(def.Plan) != def.PlanHash {
		return nil, nil, Errf(CodePlanMismatch, "the job plan on the server differs from the expected revision")
	}
	// Security boundary: the normal SSH user chooses the command line, but
	// not the key the data is encrypted to. Only the recipient installed by
	// backup-admin in a privileged session is accepted.
	if !ValidRecipient(def.Recipient) || recipient != def.Recipient {
		return nil, nil, Errf(CodeRecipientMismatch, "the recipient is not the transport key pinned in the job definition; reinstall the job plan")
	}
	var plan Plan
	if err := json.Unmarshal(def.Plan, &plan); err != nil {
		return nil, nil, Errf(CodeInvalidJob, "job plan is damaged")
	}
	if plan.JobID != job {
		return nil, nil, Errf(CodeInvalidJob, "job plan belongs to another job")
	}
	if err := plan.Validate(); err != nil {
		return nil, nil, Errf(CodeInvalidJob, "job plan is invalid: %v", err)
	}
	return &plan, &def, nil
}

// lock implements the per-job run lock. Stale locks of dead
// processes are removed.
func (e Env) lock(job, run string) (func(), error) {
	dir := e.jobState(job)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, Errf(CodeIO, "cannot create job state: %v", err)
	}
	p := filepath.Join(dir, "lock")
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d %s\n", os.Getpid(), run)
			f.Close()
			return func() { os.Remove(p) }, nil
		}
		if lockHolderAlive(p) {
			return nil, Errf(CodeJobRunning, "job is already running")
		}
		os.Remove(p)
	}
	return nil, Errf(CodeJobRunning, "job lock cannot be acquired")
}

func lockHolderAlive(p string) bool {
	raw, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 1 {
		return false
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 0 {
		return false
	}
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	// PID reuse: the process must still be the runner.
	cmd, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	return err != nil || strings.Contains(string(cmd), "backup-runner") || strings.Contains(string(cmd), ".test")
}

func (e Env) writeStatus(dir string, st *RunStatus) {
	st.UpdatedAt = time.Now().UTC()
	b, _ := json.Marshal(st)
	tmp := filepath.Join(dir, ".status.tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, filepath.Join(dir, "status.json"))
	}
}

func readStatus(dir string) (*RunStatus, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "status.json"))
	if err != nil {
		return nil, err
	}
	var st RunStatus
	return &st, json.Unmarshal(raw, &st)
}

// findRun locates a pending run across all jobs.
func (e Env) findRun(run string) (job, dir string, err error) {
	entries, _ := os.ReadDir(e.stateJobs())
	for _, en := range entries {
		if !ValidUUID(en.Name()) {
			continue
		}
		d := e.pendingDir(en.Name(), run)
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			return en.Name(), d, nil
		}
	}
	return "", "", Errf(CodeRunNotFound, "run %s is unknown", run)
}

// cleanupStale removes pending runs older than the TTL.
func (e Env) cleanupStale(job, keep string) {
	base := filepath.Join(e.jobState(job), "pending")
	entries, _ := os.ReadDir(base)
	for _, en := range entries {
		if en.Name() == keep || !ValidUUID(en.Name()) {
			continue
		}
		if info, err := en.Info(); err == nil && time.Since(info.ModTime()) > PendingTTL {
			os.RemoveAll(filepath.Join(base, en.Name()))
		}
	}
}

// readManifest loads a zstd-compressed JSON Lines manifest.
func readManifest(p string) (map[string]*Entry, error) {
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	zr, err := zstd.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out := map[string]*Entry{}
	dec := json.NewDecoder(zr)
	for {
		var en Entry
		if err := dec.Decode(&en); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		out[en.Path] = &en
	}
}

type committedInfo struct {
	RunID       string    `json:"run_id"`
	CommittedAt time.Time `json:"committed_at"`
}

// backup holds the state of one run.
type backup struct {
	env       Env
	plan      *Plan
	dir       string
	st        *RunStatus
	prev      map[string]*Entry
	prevHash  map[string]bool
	packaged  map[string]bool
	hardlinks map[string]string
	seen      map[string]bool
	names     *nameCache
	tw        *tar.Writer
	manifest  *bufio.Writer
	lastWrite time.Time
	counter   int
	// Sockets and named pipes are communication endpoints that services
	// create at runtime; they have no content and are counted, not warned.
	sockets, fifos int
}

func (b *backup) canceled() bool {
	b.counter++
	if b.counter%64 != 0 {
		return false
	}
	_, err := os.Stat(filepath.Join(b.dir, "cancel"))
	return err == nil
}

func (b *backup) progress() {
	if time.Since(b.lastWrite) > time.Second {
		b.env.writeStatus(b.dir, b.st)
		b.lastWrite = time.Now()
	}
}

func (b *backup) warn(format string, args ...any) {
	if len(b.st.Warnings) < 500 {
		b.st.Warnings = append(b.st.Warnings, fmt.Sprintf(format, args...))
	}
}

// runBackup implements "run" (phase 1 of the two-phase commit).
func (e Env) runBackup(job, run, recipient, planHash, baseline string) (any, error) {
	plan, _, err := e.loadPlan(job, planHash, recipient)
	if err != nil {
		return nil, err
	}
	rcpt, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		return nil, Errf(CodeUsage, "invalid recipient")
	}
	unlock, err := e.lock(job, run)
	if err != nil {
		return nil, err
	}
	defer unlock()
	e.cleanupStale(job, run)
	dir := e.pendingDir(job, run)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, Errf(CodeIO, "cannot create pending directory: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, Errf(CodeRunExists, "run %s already exists", run)
	}
	// Transport packages must survive a dropped SSH session.
	signalIgnoreHangup()

	st := &RunStatus{RunID: run, JobID: job, Status: RunScanning, TransferType: "full", StartedAt: time.Now().UTC(),
		PID: os.Getpid(), Warnings: []string{}}
	e.writeStatus(dir, st)
	fail := func(err error) (any, error) {
		st.Status = RunFailed
		var he *Error
		if errors.As(err, &he) {
			st.ErrorCode, st.Error = he.Code, he.Message
			if he.Code == CodeCanceled {
				st.Status = RunCanceled
			}
		} else {
			st.ErrorCode, st.Error = CodeIO, err.Error()
		}
		os.Remove(filepath.Join(dir, "package.age.tmp"))
		os.Remove(filepath.Join(dir, "manifest.jsonl"))
		e.writeStatus(dir, st)
		return nil, err
	}

	prev, err := readManifest(filepath.Join(e.jobState(job), "current-manifest.jsonl.zst"))
	if err != nil {
		return fail(Errf(CodeIO, "committed manifest cannot be read: %v", err))
	}
	base := ""
	if prev != nil {
		st.TransferType = "incremental"
		if raw, err := os.ReadFile(filepath.Join(e.jobState(job), "committed.json")); err == nil {
			var ci committedInfo
			json.Unmarshal(raw, &ci)
			base = ci.RunID
		}
	}
	b := &backup{env: e, plan: plan, dir: dir, st: st, prev: prev, prevHash: map[string]bool{}, packaged: map[string]bool{},
		hardlinks: map[string]string{}, seen: map[string]bool{},
		names: &nameCache{users: map[uint32]string{}, groups: map[uint32]string{}}}
	if baseline != "" {
		// Full baseline: hash every file again; "all" also resends every
		// object instead of relying on the central repository.
		b.plan.Hashing = "strict"
		if baseline == "all" {
			st.TransferType = "full"
		}
	}
	for _, en := range prev {
		if en.Hash != "" && baseline != "all" {
			b.prevHash[en.Hash] = true
		}
	}
	e.recoverContainers(job, func(msg string) { b.warn("%s", msg) })

	pkgTmp := filepath.Join(dir, "package.age.tmp")
	pf, err := os.OpenFile(pkgTmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(err)
	}
	defer pf.Close()
	aw, err := age.Encrypt(pf, rcpt)
	if err != nil {
		return fail(err)
	}
	zw, err := zstd.NewWriter(aw, zstd.WithEncoderLevel(compressionLevel(plan.Compression)))
	if err != nil {
		return fail(err)
	}
	b.tw = tar.NewWriter(zw)
	mf, err := os.OpenFile(filepath.Join(dir, "manifest.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(err)
	}
	b.manifest = bufio.NewWriterSize(mf, 1<<20)

	applyPriority(plan.Priority)
	// Generated artifacts are created before containers are
	// stopped (dumps need the running database) and removed afterwards.
	artifactSources, cleanupArtifacts, err := b.prepareArtifacts()
	defer cleanupArtifacts()
	if err != nil {
		mf.Close()
		return fail(err)
	}
	// Followed stacks: everything that belongs to the project now,
	// including parts added after the job was saved.
	stackSources := b.resolveStacks(context.Background(), append(append([]PlanSource(nil), plan.Sources...), artifactSources...))
	// Consistency: stop containers or run the pre command; the finally
	// function restarts containers / runs the post command in every case
	// as soon as all data has been read.
	finally, err := b.prepareConsistency(context.Background())
	released := false
	release := func() {
		if !released {
			released = true
			finally()
		}
	}
	defer release()
	if err != nil {
		release()
		mf.Close()
		return fail(err)
	}
	started := time.Now()
	sources := append([]PlanSource(nil), plan.Sources...)
	sources = append(sources, artifactSources...)
	sources = append(sources, stackSources...)
	for _, src := range sources {
		if err := b.scanSource(src); err != nil {
			release()
			mf.Close()
			return fail(err)
		}
	}
	release()
	st.CurrentSource, st.CurrentPath = "", ""
	st.ScanSeconds = time.Since(started).Seconds()
	if b.sockets > 0 {
		st.Events = append(st.Events, StatusEvent{Code: "sockets_skipped", Name: strconv.Itoa(b.sockets)})
	}
	if b.fifos > 0 {
		st.Events = append(st.Events, StatusEvent{Code: "fifos_skipped", Name: strconv.Itoa(b.fifos)})
	}
	for p := range prev {
		if !b.seen[p] {
			st.DeletedFiles++
		}
	}
	if err := b.manifest.Flush(); err != nil {
		mf.Close()
		return fail(err)
	}
	mf.Close()
	if err := b.addFile("manifest.jsonl", filepath.Join(dir, "manifest.jsonl")); err != nil {
		return fail(err)
	}
	info := PackageInfo{RunID: run, JobID: job, PlanHash: planHash, TransferType: st.TransferType, BaseRunID: base,
		Status: *st, CreatedAt: time.Now().UTC()}
	raw, _ := json.Marshal(info)
	if err := b.addBytes("run.json", raw); err != nil {
		return fail(err)
	}
	for _, c := range []io.Closer{b.tw, zw, aw} {
		if err := c.Close(); err != nil {
			return fail(err)
		}
	}
	if err := pf.Sync(); err != nil {
		return fail(err)
	}
	pf.Close()
	// Keep a compressed copy of the new manifest for the commit.
	if err := compressFile(filepath.Join(dir, "manifest.jsonl"), filepath.Join(dir, "manifest.jsonl.zst")); err != nil {
		return fail(err)
	}
	os.Remove(filepath.Join(dir, "manifest.jsonl"))
	sum, size, err := fileSHA256(pkgTmp)
	if err != nil {
		return fail(err)
	}
	if err := os.Rename(pkgTmp, filepath.Join(dir, "package.age")); err != nil {
		return fail(err)
	}
	st.Status, st.PackageSHA256, st.PackageBytes = RunReady, sum, size
	e.writeStatus(dir, st)
	return st, nil
}

func compressionLevel(mode string) zstd.EncoderLevel {
	switch mode {
	case "fast":
		return zstd.SpeedFastest
	case "maximum":
		return zstd.SpeedBestCompression
	}
	return zstd.SpeedDefault
}

func compressFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	zw, err := zstd.NewWriter(out)
	if err != nil {
		out.Close()
		return err
	}
	if _, err := io.Copy(zw, in); err != nil {
		zw.Close()
		out.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func fileSHA256(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func (b *backup) addBytes(name string, data []byte) error {
	if err := b.tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err := b.tw.Write(data)
	return err
}

func (b *backup) addFile(name, p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := b.tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: fi.Size(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(b.tw, f)
	return err
}

func (b *backup) scanSource(src PlanSource) error {
	excludes := make([]*regexp.Regexp, 0, len(src.Excludes))
	for _, x := range src.Excludes {
		re, _ := compileExclude(x)
		excludes = append(excludes, re)
	}
	fi, err := os.Lstat(src.Path)
	if err == nil && fi.Mode()&fs.ModeSymlink != 0 && src.FollowSymlinks {
		if t, terr := os.Stat(src.Path); terr == nil {
			fi = t
		}
	}
	if err != nil {
		if src.MissingPolicy == "warn" {
			b.st.Events = append(b.st.Events, StatusEvent{Code: "source_missing", Name: src.Path})
			return nil
		}
		return Errf(CodeSourceMissing, "source %s is missing", src.Path)
	}
	rootDev := uint64(0)
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		rootDev = uint64(st.Dev)
	}
	visited := map[string]bool{}
	return b.walk(src, src.Path, fi, excludes, rootDev, visited, true)
}

func (b *backup) walk(src PlanSource, p string, fi fs.FileInfo, excludes []*regexp.Regexp, rootDev uint64, visited map[string]bool, isRoot bool) error {
	if b.canceled() {
		return Errf(CodeCanceled, "the run was canceled")
	}
	if ExcludedBySystem(p) {
		return nil
	}
	if !isRoot {
		rel := relTo(src.Path, p)
		for _, re := range excludes {
			if re.MatchString(rel) {
				return nil
			}
		}
	}
	if b.seen[p] {
		return nil // overlapping sources: the first source owns the path
	}
	en, ok := entryFromInfo(p, src.SourceID, fi, b.names)
	if !ok {
		switch {
		case fi.Mode()&fs.ModeSocket != 0:
			b.sockets++
		case fi.Mode()&fs.ModeNamedPipe != 0:
			b.fifos++
		default:
			b.warn("skipped special file %s", p)
		}
		return nil
	}
	b.seen[p] = true
	if en.Type == "dir" || isRoot {
		b.st.CurrentSource, b.st.CurrentPath = src.SourceID, p
	}
	if en.Type == "file" {
		if err := b.processFile(src, en, fi); err != nil {
			if errors.Is(err, errSkip) {
				delete(b.seen, p)
				return nil
			}
			return err
		}
	}
	if err := b.writeEntry(en); err != nil {
		return err
	}
	// Non-recursive directory sources contain the directory and its direct
	// entries; sub-directories are recorded but not descended.
	if en.Type != "dir" || (!src.Recursive && !isRoot) {
		return nil
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if st != nil {
		key := strconv.FormatUint(uint64(st.Dev), 10) + ":" + strconv.FormatUint(st.Ino, 10)
		if visited[key] {
			b.warn("symlink loop at %s skipped", p)
			return nil
		}
		visited[key] = true
		if src.OneFilesystem && uint64(st.Dev) != rootDev {
			b.warn("mount point %s not descended (stay on same file system)", p)
			return nil
		}
	}
	children, err := sortedDir(p)
	if err != nil {
		b.warn("directory %s cannot be read: %v", p, err)
		if src.Critical {
			return Errf(CodeIO, "directory %s cannot be read", p)
		}
	}
	for _, c := range children {
		cp := filepath.Join(p, c.Name())
		cfi, err := os.Lstat(cp)
		if err != nil {
			b.warn("%s vanished during the scan", cp)
			continue
		}
		if cfi.Mode()&fs.ModeSymlink != 0 && src.FollowSymlinks {
			if t, err := os.Stat(cp); err == nil {
				cfi = t
			}
		}
		if err := b.walk(src, cp, cfi, excludes, rootDev, visited, false); err != nil {
			return err
		}
	}
	return nil
}

var errSkip = errors.New("skip entry")

// processFile determines the content hash and adds new content to the
// package.
func (b *backup) processFile(src PlanSource, en *Entry, fi fs.FileInfo) error {
	b.st.FilesScanned++
	b.st.LogicalBytes += en.Size
	defer b.progress()
	prev := b.prev[en.Path]
	if b.plan.Hashing == "balanced" && en.unchanged(prev) {
		en.Hash = prev.Hash
		return nil
	}
	if en.Hardlink != "" {
		if h, ok := b.hardlinks[en.Hardlink]; ok {
			en.Hash = h
			b.countChange(en, prev)
			return nil
		}
	}
	for attempt := 0; ; attempt++ {
		tmp, err := os.CreateTemp(b.dir, ".obj-")
		if err != nil {
			return err
		}
		sum, n, err := hashFile(en.Path, tmp, fi)
		tmp.Close()
		if err == nil {
			en.Hash = sum
			err = b.addPayload(sum, tmp.Name(), n)
			os.Remove(tmp.Name())
			if err != nil {
				return err
			}
			break
		}
		os.Remove(tmp.Name())
		if errors.Is(err, errUnstable) && attempt == 0 {
			if nfi, serr := os.Lstat(en.Path); serr == nil {
				fi = nfi
				en.Size, en.MtimeNs = nfi.Size(), nfi.ModTime().UnixNano()
			}
			continue
		}
		if errors.Is(err, errUnstable) {
			if src.Critical {
				return Errf(CodeFileUnstable, "%s changed while it was read (twice)", en.Path)
			}
			b.warn("%s changed while it was read and was skipped", en.Path)
			return errSkip
		}
		if src.Critical {
			return Errf(CodeIO, "%s cannot be read: %v", en.Path, err)
		}
		b.warn("%s cannot be read and was skipped: %v", en.Path, err)
		return errSkip
	}
	if en.Hardlink != "" {
		b.hardlinks[en.Hardlink] = en.Hash
	}
	b.countChange(en, prev)
	return nil
}

func (b *backup) countChange(en *Entry, prev *Entry) {
	if prev == nil || prev.Hash != en.Hash {
		b.st.ChangedFiles++
		b.st.ChangedBytes += en.Size
	}
}

func (b *backup) addPayload(sum, p string, size int64) error {
	if b.prevHash[sum] || b.packaged[sum] {
		return nil
	}
	b.packaged[sum] = true
	b.st.PayloadObjects++
	if err := b.addFile("payload/"+sum, p); err != nil {
		return err
	}
	return nil
}

func (b *backup) writeEntry(en *Entry) error {
	raw, err := json.Marshal(en)
	if err != nil {
		return err
	}
	b.manifest.Write(raw)
	return b.manifest.WriteByte('\n')
}

// runStatus implements "status".
func (e Env) runStatus(run string) (any, error) {
	_, dir, err := e.findRun(run)
	if err != nil {
		return nil, err
	}
	st, err := readStatus(dir)
	if err != nil {
		return nil, Errf(CodeIO, "status of run %s cannot be read", run)
	}
	// A run that stopped without final state was interrupted.
	if st.Status == RunScanning && st.PID > 0 && syscall.Kill(st.PID, 0) != nil {
		st.Status, st.ErrorCode, st.Error = RunFailed, CodeIO, "the runner process ended unexpectedly"
	}
	return st, nil
}

// runCancel requests cancellation of an active run.
func (e Env) runCancel(run string) (any, error) {
	_, dir, err := e.findRun(run)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "cancel"), nil, 0o600); err != nil {
		return nil, Errf(CodeIO, "cannot request cancellation: %v", err)
	}
	return map[string]string{"run_id": run, "status": "cancel_requested"}, nil
}

// runCommit implements phase 2 of the two-phase commit.
func (e Env) runCommit(run string) (any, error) {
	job, dir, err := e.findRun(run)
	if err != nil {
		// Idempotence: a repeated commit of the last committed run succeeds.
		entries, _ := os.ReadDir(e.stateJobs())
		for _, en := range entries {
			raw, rerr := os.ReadFile(filepath.Join(e.jobState(en.Name()), "committed.json"))
			var ci committedInfo
			if rerr == nil && json.Unmarshal(raw, &ci) == nil && ci.RunID == run {
				return map[string]any{"run_id": run, "committed": true}, nil
			}
		}
		return nil, err
	}
	st, err := readStatus(dir)
	if err != nil || st.Status != RunReady {
		return nil, Errf(CodeRunNotReady, "run %s is not ready for commit", run)
	}
	unlock, err := e.lock(job, run)
	if err != nil {
		return nil, err
	}
	defer unlock()
	state := e.jobState(job)
	if err := os.Rename(filepath.Join(dir, "manifest.jsonl.zst"), filepath.Join(state, "current-manifest.jsonl.zst")); err != nil {
		return nil, Errf(CodeIO, "cannot activate the new manifest: %v", err)
	}
	ci, _ := json.Marshal(committedInfo{RunID: run, CommittedAt: time.Now().UTC()})
	tmp := filepath.Join(state, ".committed.tmp")
	if err := os.WriteFile(tmp, ci, 0o600); err == nil {
		os.Rename(tmp, filepath.Join(state, "committed.json"))
	}
	os.RemoveAll(dir)
	return map[string]any{"run_id": run, "committed": true}, nil
}

// runCleanup removes a pending run that will not be committed.
func (e Env) runCleanup(run string) (any, error) {
	_, dir, err := e.findRun(run)
	if err != nil {
		return nil, err
	}
	if st, err := readStatus(dir); err == nil && st.Status == RunScanning && st.PID > 0 && syscall.Kill(st.PID, 0) == nil {
		return nil, Errf(CodeRunActive, "run %s is still active; cancel it first", run)
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, Errf(CodeIO, "cannot remove run: %v", err)
	}
	return map[string]any{"run_id": run, "removed": true}, nil
}

// runFetch streams the encrypted package from offset to w (raw bytes).
// The bandwidth limit of the plan is applied here.
func (e Env) runFetch(run string, offset int64, w io.Writer) error {
	job, dir, err := e.findRun(run)
	if err != nil {
		return err
	}
	st, err := readStatus(dir)
	if err != nil || st.Status != RunReady {
		return Errf(CodeRunNotReady, "run %s has no package ready", run)
	}
	var limit int64
	if raw, err := os.ReadFile(filepath.Join(e.jobsDir(), job+".json")); err == nil {
		var def JobDefinition
		var plan Plan
		if json.Unmarshal(raw, &def) == nil && json.Unmarshal(def.Plan, &plan) == nil {
			limit = plan.BandwidthBps
		}
	}
	f, err := os.Open(filepath.Join(dir, "package.age"))
	if err != nil {
		return Errf(CodeIO, "package cannot be opened: %v", err)
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return Errf(CodeUsage, "invalid offset")
	}
	_, err = io.Copy(&rateWriter{w: w, bps: limit, start: time.Now()}, f)
	return err
}

// rateWriter limits throughput to bps bytes per second (0 = unlimited).
type rateWriter struct {
	w       io.Writer
	bps     int64
	written int64
	start   time.Time
}

func (r *rateWriter) Write(p []byte) (int, error) {
	if r.bps <= 0 {
		return r.w.Write(p)
	}
	total := 0
	for len(p) > 0 {
		chunk := p
		if int64(len(chunk)) > r.bps/10+1 {
			chunk = p[:r.bps/10+1]
		}
		n, err := r.w.Write(chunk)
		total += n
		r.written += int64(n)
		if err != nil {
			return total, err
		}
		p = p[n:]
		expected := time.Duration(float64(r.written) / float64(r.bps) * float64(time.Second))
		if d := expected - time.Since(r.start); d > 0 {
			time.Sleep(d)
		}
	}
	return total, nil
}

func signalIgnoreHangup() {
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
}
