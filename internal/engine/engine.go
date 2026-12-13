package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/docker"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/notify"
	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/repo"
	"cloudbackupmanager/internal/repokeys"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/sshx"
	"cloudbackupmanager/internal/transport"
)

// Error codes of the engine.
const (
	CodeJobDisabled    = "JOB_DISABLED"
	CodeJobNotReady    = "JOB_NOT_READY"
	CodeServerNotReady = "SERVER_NOT_READY"
	CodeAlreadyActive  = "JOB_ALREADY_RUNNING"
	// CodeTransportKeyMissing: the installation has no usable transport identity.
	CodeTransportKeyMissing = "TRANSPORT_KEY_MISSING"
	CodeTransfer            = "TRANSFER_FAILED"
	CodeChecksum            = "TRANSFER_CHECKSUM_MISMATCH"
	CodeCanceled            = "RUN_CANCELED"
)

// retryDelays are the waits before the automatic retries of a failed run.
var retryDelays = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

// Engine executes backup runs.
type Engine struct {
	transport *transport.Store
	store     *Store
	jobs      *jobs.Store
	servers   *servers.Service
	repo      *repo.Repo
	audit     *audit.Recorder
	settings  *settings.Service
	log       *slog.Logger

	// PollInterval is the remote status poll interval (tests shorten it).
	PollInterval time.Duration

	mu      sync.Mutex
	running map[string]*activeRun // run id -> active run
	wake    chan struct{}
	// verifyQueue holds restore point IDs waiting for verification.
	verifyQueue chan string
	docker      *docker.Store
	restores    restoreState
	notify      *notify.Notifier
	keys        *repokeys.Store
	encrypting  map[string]bool
	lastGC      map[string]time.Time
	wg          sync.WaitGroup
	// OnReport receives the report of every run that ends (not of reports
	// written later for past runs).
	OnReport func(ctx context.Context, r *Report)
}

type activeRun struct {
	serverID string
	cancel   context.CancelFunc
	canceled bool
	track    *tracker
}

// New creates an engine.
func New(store *Store, js *jobs.Store, srv *servers.Service, rp *repo.Repo, rec *audit.Recorder, st *settings.Service, log *slog.Logger) *Engine {
	return &Engine{store: store, jobs: js, servers: srv, repo: rp, audit: rec, settings: st, log: log,
		PollInterval: 2 * time.Second, running: map[string]*activeRun{}, wake: make(chan struct{}, 1),
		verifyQueue: make(chan string, 5000),
		restores:    restoreState{locked: map[string]string{}, cancels: map[string]context.CancelFunc{}},
		encrypting:  map[string]bool{}, lastGC: map[string]time.Time{}}
}

// Store returns the run store.
func (e *Engine) Store() *Store { return e.store }

// Repo returns the repository.
func (e *Engine) Repo() *repo.Repo { return e.repo }

// Recover marks interrupted runs and removes incomplete local data. It is
// called once on startup.
func (e *Engine) Recover(ctx context.Context) {
	ids, err := e.store.InterruptOpen(ctx)
	if err != nil {
		e.log.Error("cannot mark interrupted runs", "error", err)
	}
	if len(ids) > 0 {
		e.log.Warn("runs interrupted by restart", "count", len(ids))
	}
	e.repo.CleanupPending()
	e.store.ResetVerification(ctx)
	e.recoverRestores(ctx)
}

// Start runs the dispatcher and the verification worker until ctx ends.
func (e *Engine) Start(ctx context.Context) {
	e.wg.Add(1)
	go e.verifyWorker(ctx)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.refreshUnmeasuredChains(ctx)
	}()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.backfillReports(ctx)
	}()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			e.dispatch(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-e.wake:
			}
		}
	}()
}

// Wait blocks until the dispatcher and all runs have stopped.
func (e *Engine) Wait() { e.wg.Wait() }

func (e *Engine) poke() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Enqueue creates a queued run for a job.
func (e *Engine) Enqueue(ctx context.Context, jobID, trigger, requestedBy, note string, pin bool) (*Run, error) {
	return e.EnqueueBaseline(ctx, jobID, trigger, requestedBy, note, pin, "")
}

// EnqueueBaseline queues a run; baseline "rehash" or "all" requests a new
// full baseline.
func (e *Engine) EnqueueBaseline(ctx context.Context, jobID, trigger, requestedBy, note string, pin bool, baseline string) (*Run, error) {
	if baseline != "" && baseline != "rehash" && baseline != "all" {
		return nil, jobs.FieldErrors{"full_baseline": "must be rehash or all"}
	}
	j, err := e.jobs.Get(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if !j.Enabled {
		return nil, &RunError{Code: CodeJobDisabled, Message: "the job is disabled"}
	}
	if j.RemoteState != "installed" {
		return nil, &RunError{Code: CodeJobNotReady, Message: "the job plan is not installed on the server"}
	}
	if active, err := e.store.Active(ctx, jobID); err != nil {
		return nil, err
	} else if active {
		return nil, &RunError{Code: CodeAlreadyActive, Message: "the job is already queued or running"}
	}
	if baseline != "" {
		if srv, err := e.servers.Store().Get(ctx, j.ServerID); err != nil || srv.HelperStatus != servers.HelperCurrent {
			return nil, &RunError{Code: CodeJobNotReady, Message: "a full baseline needs the current remote helper"}
		}
	}
	r := &Run{ID: ids.New(), JobID: jobID, Trigger: trigger, RequestedBy: requestedBy, Attempt: 1, Note: note, PinResult: pin, FullBaseline: baseline}
	if err := e.store.Create(ctx, r); err != nil {
		return nil, err
	}
	e.store.Event(ctx, r.ID, "info", StatusQueued, "queued", P{"trigger": trigger}, "Queued ("+trigger+")")
	e.poke()
	return e.store.Get(ctx, r.ID)
}

// Cancel requests cancellation of a queued or running run.
func (e *Engine) Cancel(ctx context.Context, id string) error {
	r, err := e.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if Terminal(r.Status) {
		return &RunError{Code: "RUN_FINISHED", Message: "the run has already finished"}
	}
	cancelActive := func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		if ar := e.running[id]; ar != nil {
			ar.canceled = true
			ar.cancel()
			return true
		}
		return false
	}
	if cancelActive() {
		return nil
	}
	if e.store.CancelQueued(ctx, id, "canceled before start") {
		e.store.Event(ctx, id, "warning", StatusCanceled, "canceled_before_start", nil, "Canceled before start")
		return nil
	}
	// The dispatcher claimed the run in the meantime (claim and registration
	// happen under the same lock): cancel the active run.
	if cancelActive() {
		return nil
	}
	// Neither queued nor active (e.g. left over from an interrupted start).
	if cur, err := e.store.Get(ctx, id); err == nil && !Terminal(cur.Status) {
		e.store.Finish(ctx, id, StatusCanceled, CodeCanceled, "canceled")
		return nil
	}
	return &RunError{Code: "RUN_FINISHED", Message: "the run has already finished"}
}

// RunError is an engine error with a code.
type RunError struct {
	Code      string
	Message   string
	Transient bool
}

func (e *RunError) Error() string { return e.Code + ": " + e.Message }

func (e *Engine) dispatch(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	queued, err := e.store.Queued(ctx, time.Now())
	if err != nil {
		e.log.Error("queue read failed", "error", err)
		return
	}
	g := e.settings.Get().General
	e.mu.Lock()
	defer e.mu.Unlock()
	perServer := map[string]int{}
	for _, ar := range e.running {
		perServer[ar.serverID]++
	}
	for _, r := range queued {
		if len(e.running) >= g.MaxJobsGlobal {
			return
		}
		if perServer[r.ServerID] >= g.MaxJobsPerServer || e.running[r.ID] != nil {
			continue
		}
		// Waiting for server maintenance or for the
		// encryption of the job's repository.
		if e.ServerLocked(r.ServerID) || e.encrypting[r.JobID] {
			continue
		}
		// Claim atomically: a run canceled after the queue was read stays
		// canceled and is not executed.
		if !e.store.Claim(ctx, r.ID) {
			continue
		}
		runCtx, cancel := context.WithCancel(ctx)
		ar := &activeRun{serverID: r.ServerID, cancel: cancel, track: &tracker{}}
		e.running[r.ID] = ar
		perServer[r.ServerID]++
		e.wg.Add(1)
		go func(r *Run) {
			defer e.wg.Done()
			defer cancel()
			e.execute(runCtx, r, ar)
			e.mu.Lock()
			delete(e.running, r.ID)
			e.mu.Unlock()
			e.poke()
		}(r)
	}
}

// execution holds the state of one run.
type execution struct {
	e     *Engine
	track *tracker
	// scanEstimate is the logical size of the previous successful run.
	scanEstimate int64
	run          *Run
	job          *jobs.Job
	srv          *servers.Server
	client       *sshx.Client
	conn         interface {
		Normal(context.Context) (*sshx.Client, error)
	}
}

func (x *execution) phase(ctx context.Context, status string) {
	x.run.Status = status
	// Phases without measurable work show an indeterminate bar.
	switch status {
	case StatusConnecting, StatusStarting, StatusReady, StatusCommitting, StatusRetention:
		x.track.setPhase(status, 0, false, 0)
	case StatusScanning:
		x.track.setPhase(status, x.scanEstimate, true, 0)
	}
	x.e.store.SetPhase(ctx, x.run.ID, status)
}

func (x *execution) event(ctx context.Context, code string, params P, msg string) {
	x.e.store.Event(ctx, x.run.ID, "info", x.run.Status, code, params, msg)
}

func (x *execution) warn(ctx context.Context, code string, params P, msg string) {
	x.e.store.Event(ctx, x.run.ID, "warning", x.run.Status, code, params, msg)
}

func (e *Engine) execute(ctx context.Context, r *Run, ar *activeRun) {
	x := &execution{e: e, run: r, track: ar.track}
	if x.track == nil {
		x.track = &tracker{}
	}
	// The report is written once the run has its final state and events.
	defer func() {
		if err := e.WriteReport(context.WithoutCancel(ctx), r.ID); err != nil {
			e.log.Warn("backup report not written", "run", r.ID, "error", err)
		}
	}()
	err := x.do(ctx)
	bg := context.WithoutCancel(ctx)
	if x.client != nil {
		x.client.Close()
	}
	os.Remove(e.repo.PartialPath(r.ID))
	if err == nil {
		e.store.Finish(bg, r.ID, StatusCompleted, "", "")
		e.store.Event(bg, r.ID, "info", StatusCompleted, "completed", nil, "Completed")
		e.RefreshHealth(bg, r.JobID)
		e.notify.Resolve(bg, "backup_failed", "job", r.JobID, e.jobMessage(bg, r.JobID, "", "/runs/"+r.ID))
		e.audit.Record(bg, audit.Event{Actor: audit.Actor{Username: "system"}, Action: "backup.completed", Category: audit.CategoryBackup,
			EntityType: "job", EntityID: r.JobID, Success: true, Metadata: map[string]any{"run_id": r.ID, "restore_point_id": r.RestorePointID}})
		return
	}
	code, msg, transient := classify(err)
	status := StatusFailed
	e.mu.Lock()
	canceled := ar.canceled
	e.mu.Unlock()
	if canceled {
		status, code, msg, transient = StatusCanceled, CodeCanceled, "canceled by user", false
	} else if ctx.Err() != nil {
		status, code, msg, transient = StatusInterrupted, "INTERRUPTED", "the application is shutting down", false
	}
	// Remote cleanup is best effort: pending runs also expire after 24 h.
	if x.srv != nil && r.Status != StatusQueued && r.Status != StatusConnecting {
		x.remoteCleanup(bg, status == StatusCanceled)
	}
	e.store.Finish(bg, r.ID, status, code, msg)
	e.store.Event(bg, r.ID, "error", status, "run_failed", P{"code": code, "message": msg}, msg)
	e.RefreshHealth(bg, r.JobID)
	if status != StatusCanceled {
		e.notify.Raise(bg, "backup_failed", "job", r.JobID, e.jobMessage(bg, r.JobID, code+": "+msg, "/runs/"+r.ID))
	}
	if code == sshx.CodeHostKeyChanged && x.srv != nil {
		e.notify.Raise(bg, "host_key_changed", "server", x.srv.ID, notify.Message{Entity: x.srv.Name, Detail: msg, Link: "/servers/" + x.srv.ID})
	}
	e.audit.Record(bg, audit.Event{Actor: audit.Actor{Username: "system"}, Action: "backup.failed", Category: audit.CategoryBackup,
		EntityType: "job", EntityID: r.JobID, Success: false, Metadata: map[string]any{"run_id": r.ID, "code": code, "status": status}})
	// The server's reference state assumes objects the repository no longer
	// has (e.g. the newest restore point was deleted manually). An
	// incremental run can never succeed from there, so a run that transfers
	// all file contents follows immediately and heals the chain.
	if status == StatusFailed && code == repo.CodeMissingObject && r.FullBaseline != "all" {
		now := time.Now()
		heal := &Run{ID: ids.New(), JobID: r.JobID, Trigger: "retry", RequestedBy: r.RequestedBy, Attempt: r.Attempt + 1,
			Note: r.Note, PinResult: r.PinResult, NotBefore: &now, FullBaseline: "all"}
		if err := e.store.Create(bg, heal); err == nil {
			e.store.Event(bg, heal.ID, "info", StatusQueued, "full_transfer_queued", nil,
				"The repository lacks data the server's last state refers to; all file contents are transferred again")
			e.store.Event(bg, r.ID, "info", status, "full_transfer_scheduled", nil, "A run transferring all file contents was scheduled")
			e.poke()
		}
		return
	}
	if status == StatusFailed && transient && r.Attempt < len(retryDelays)+1 {
		nb := time.Now().Add(retryDelays[r.Attempt-1])
		retry := &Run{ID: ids.New(), JobID: r.JobID, Trigger: "retry", RequestedBy: r.RequestedBy, Attempt: r.Attempt + 1,
			Note: r.Note, PinResult: r.PinResult, NotBefore: &nb, FullBaseline: r.FullBaseline}
		if err := e.store.Create(bg, retry); err == nil {
			e.store.Event(bg, retry.ID, "info", StatusQueued, "retry_queued", P{"attempt": retry.Attempt - 1, "max": len(retryDelays)}, fmt.Sprintf("Retry %d of %d scheduled after transient error", retry.Attempt-1, len(retryDelays)))
			e.store.Event(bg, r.ID, "info", status, "retry_scheduled", P{"at": nb.UTC().Format(time.RFC3339)}, "Retry scheduled at "+nb.Format(time.RFC3339))
		}
	}
}

// classify maps errors to codes and retry eligibility.
func classify(err error) (code, msg string, transient bool) {
	var re *RunError
	var he *remote.Error
	var se *sshx.Error
	var rpe *repo.Error
	switch {
	case errors.As(err, &re):
		return re.Code, re.Message, re.Transient
	case errors.As(err, &he):
		return he.Code, he.Message, false
	case errors.As(err, &rpe):
		return rpe.Code, rpe.Message, false
	case errors.As(err, &se):
		transient = se.Code == sshx.CodeUnreachable || se.Code == sshx.CodeHandshakeFailed || se.Code == sshx.CodeCommandFailed
		return se.Code, se.Message, transient
	case errors.Is(err, context.DeadlineExceeded):
		return "REMOTE_TIMEOUT", "the operation timed out", true
	}
	return "INTERNAL_ERROR", err.Error(), false
}

func (x *execution) do(ctx context.Context) error {
	e, r := x.e, x.run
	x.phase(ctx, StatusConnecting)
	j, err := e.jobs.Get(ctx, r.JobID)
	if err != nil {
		return err
	}
	x.job = j
	if !j.Enabled {
		return &RunError{Code: CodeJobDisabled, Message: "the job is disabled"}
	}
	// The newest restore point was deleted manually: the server would only
	// send changes against data the repository no longer has, so this run
	// transfers all file contents (no failed run first).
	if r.FullBaseline == "" && e.store.lastCommittedPointDeleted(ctx, j.ID) {
		r.FullBaseline = "all"
		e.store.setFullBaseline(ctx, r.ID, "all")
		x.event(ctx, "full_transfer_needed", nil, "The newest restore point was deleted; all file contents are transferred again")
	}
	if err := x.checkCritical(); err != nil {
		return err
	}
	conn, srv, err := e.servers.Connector(ctx, j.ServerID)
	if err != nil {
		return err
	}
	x.srv, x.conn = srv, conn
	if srv.SetupState != servers.SetupReady {
		return &RunError{Code: CodeServerNotReady, Message: "the server is not ready for backups (remote helper missing)"}
	}
	client, err := conn.Normal(ctx)
	if err != nil {
		return err
	}
	x.client = client
	x.event(ctx, "connected", P{"server": srv.Name}, "Connected to "+srv.Name)

	// Packages are encrypted to the long-lived transport identity of this
	// installation, whose public key is pinned in the job definition on the
	// server. The private key never leaves this process.
	if e.transport == nil {
		return &RunError{Code: CodeTransportKeyMissing, Message: "the transport identity is not configured"}
	}
	identity, err := e.transport.Identity(ctx)
	if err != nil {
		return &RunError{Code: CodeTransportKeyMissing, Message: err.Error()}
	}
	// While scanning, the logical size of the previous successful run is
	// the best estimate of the total.
	x.scanEstimate = e.store.LastCompletedLogicalBytes(ctx, j.ID)
	status, err := x.remoteRun(ctx, identity.Recipient().String())
	if err != nil {
		return err
	}
	r.TransferType, r.FileCount, r.ChangedFiles, r.DeletedFiles = status.TransferType, status.FilesScanned, status.ChangedFiles, status.DeletedFiles
	r.LogicalBytes, r.ChangedBytes = status.LogicalBytes, status.ChangedBytes
	r.Stats = map[string]any{"scan_seconds": status.ScanSeconds, "package_bytes": status.PackageBytes, "payload_objects": status.PayloadObjects}
	e.store.Progress(ctx, r)
	events := status.Events
	for _, w := range status.Warnings {
		// Older helpers report missing sources as text.
		if path, ok := legacyMissingSource(w); ok {
			events = append(events, remote.StatusEvent{Code: "source_missing", Name: path})
			continue
		}
		x.warn(ctx, "remote_warning", P{"text": w}, w)
	}
	var knownMissing map[string]bool
	for _, ev := range events {
		if ev.Code == "source_missing" {
			// A missing source is a warning once; while it stays missing,
			// later runs only note it.
			if knownMissing == nil {
				knownMissing = e.store.LastMissingSources(ctx, x.run.JobID)
			}
			if knownMissing[ev.Name] {
				x.event(ctx, "source_still_missing", P{"name": ev.Name}, "Source "+ev.Name+" is still missing and was skipped")
			} else {
				x.warn(ctx, "source_missing", P{"name": ev.Name}, "Source "+ev.Name+" is missing and was skipped")
			}
			continue
		}
		x.event(ctx, ev.Code, P{"name": ev.Name}, ev.Code+" "+ev.Name)
	}
	if status.StoppedContainers > 0 {
		x.event(ctx, "containers_stopped", P{"stopped": status.StoppedContainers, "started": status.StartedContainers},
			fmt.Sprintf("%d container(s) stopped for the backup, %d started again", status.StoppedContainers, status.StartedContainers))
	}
	x.phase(ctx, StatusReady)
	x.event(ctx, "package_ready", P{"files": status.FilesScanned, "changed": status.ChangedFiles, "deleted": status.DeletedFiles,
		"bytes": status.PackageBytes}, fmt.Sprintf("Package ready: %d files scanned, %d changed, %d deleted, %s to transfer",
		status.FilesScanned, status.ChangedFiles, status.DeletedFiles, humanBytes(status.PackageBytes)))

	if err := x.checkSpace(status.PackageBytes); err != nil {
		return err
	}
	t0 := time.Now()
	x.phase(ctx, StatusDownloading)
	if err := x.download(ctx, status); err != nil {
		return err
	}
	r.Stats["transfer_seconds"] = time.Since(t0).Seconds()

	x.phase(ctx, StatusIngesting)
	rpID := ids.New()
	f, err := os.Open(e.repo.PartialPath(r.ID))
	if err != nil {
		return err
	}
	var pkgSize int64
	if info, err := f.Stat(); err == nil {
		pkgSize = info.Size()
	}
	x.track.setPhase(StatusIngesting, pkgSize, false, 0)
	prog := &repo.IngestProgress{
		Objects: status.PayloadObjects,
		Step:    func(step string) { x.track.setStep(step, step == repo.IngestStepObjects) },
		Items:   x.track.setItems,
	}
	res, err := e.repo.IngestWithProgress(ctx, j.ID, rpID, r.ID, &countingReader{r: f, onAdd: x.track.setDone}, identity, prog)
	f.Close()
	if err != nil {
		return err
	}
	r.NewObjects, r.NewObjectBytes, r.RestorePointID = res.NewObjects, res.NewObjectBytes, rpID
	r.Stats["ingest_seconds"] = res.Duration.Seconds()
	rp := &RestorePoint{ID: rpID, JobID: j.ID, RunID: r.ID, CreatedAt: res.Info.CreatedAt, TransferType: res.Info.TransferType,
		LogicalBytes: res.LogicalBytes, PhysicalNewBytes: res.NewObjectBytes, FileCount: res.Files, Pinned: r.PinResult, Note: r.Note}
	if err := e.store.InsertRestorePoint(ctx, rp, e.repo.ManifestPath(j.ID, rpID)); err != nil {
		e.repo.DeleteRestorePoint(j.ID, rpID)
		return err
	}
	e.store.Progress(ctx, r)
	x.event(ctx, "restore_point_committed", P{"objects": res.NewObjects, "bytes": res.NewObjectBytes},
		fmt.Sprintf("Restore point committed (%d new objects, %s)", res.NewObjects, humanBytes(res.NewObjectBytes)))

	// Phase 2 of the two-phase commit: only now the server may advance its
	// reference state.
	x.phase(ctx, StatusCommitting)
	if err := x.runnerJSON(context.WithoutCancel(ctx), "commit --run "+r.ID, nil); err != nil {
		// The local restore point is valid; the next run is simply based on
		// the previous remote state and transfers more data.
		x.warn(ctx, "commit_failed", P{"error": err.Error()}, "Remote commit failed ("+err.Error()+"); the next run transfers the changes again")
	}

	x.phase(ctx, StatusRetention)
	if err := e.applyRetention(context.WithoutCancel(ctx), j, r.ID); err != nil {
		x.warn(ctx, "retention_failed", P{"error": err.Error()}, "Retention failed: "+err.Error())
	}
	// Stored sizes and backup types follow the chain: the new point is
	// measured against its predecessor, and if retention removed the old
	// full backup, the new oldest point is measured as full backup.
	if err := e.RefreshChain(context.WithoutCancel(ctx), j.ID); err != nil {
		e.log.Warn("restore point sizes could not be updated", "job", j.ID, "error", err)
	}
	return nil
}

func (x *execution) runnerJSON(ctx context.Context, sub string, v any) error {
	res, err := x.client.Run(ctx, servers.RunnerCommand(sub), nil)
	if err != nil {
		return err
	}
	resp, err := remote.ParseResponse(res.Stdout)
	if err != nil {
		return &RunError{Code: servers.CodeHelperBroken, Message: "no runner response: " + truncate(string(res.Stderr), 300), Transient: false}
	}
	return resp.Decode(v)
}

// remoteRun starts the remote run and polls its status.
func (x *execution) remoteRun(ctx context.Context, recipient string) (*remote.RunStatus, error) {
	e, r := x.e, x.run
	x.phase(ctx, StatusStarting)
	cmd := servers.RunnerCommand(fmt.Sprintf("run --job %s --run %s --recipient %s --plan %s", x.job.ID, r.ID, recipient, x.job.RemotePlanHash))
	if r.FullBaseline != "" {
		transfer := "changed"
		if r.FullBaseline == "all" {
			transfer = "all"
		}
		cmd = servers.RunnerCommand(fmt.Sprintf("run-full --job %s --run %s --recipient %s --plan %s --transfer %s", x.job.ID, r.ID, recipient,
			x.job.RemotePlanHash, transfer))
	}
	type result struct {
		res *sshx.Result
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := x.client.Run(ctx, cmd, nil)
		done <- result{res, err}
	}()
	x.phase(ctx, StatusScanning)
	x.event(ctx, "scan_started", nil, "Remote scan started")
	ticker := time.NewTicker(e.PollInterval)
	defer ticker.Stop()
	var poller *sshx.Client
	defer func() {
		if poller != nil {
			poller.Close()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			// Ask the runner to stop; cleanup follows in execute().
			if c, err := x.conn.Normal(context.WithoutCancel(ctx)); err == nil {
				c.Run(context.WithoutCancel(ctx), servers.RunnerCommand("cancel --run "+r.ID), nil)
				c.Close()
			}
			return nil, ctx.Err()
		case out := <-done:
			if out.err == nil {
				resp, err := remote.ParseResponse(out.res.Stdout)
				if err != nil {
					return nil, &RunError{Code: servers.CodeHelperBroken, Message: "no runner response: " + truncate(string(out.res.Stderr), 300)}
				}
				var st remote.RunStatus
				if err := resp.Decode(&st); err != nil {
					return nil, err
				}
				return &st, nil
			}
			// The SSH session broke; the runner continues in the background.
			x.warn(ctx, "connection_lost", nil, "Connection lost during the remote run; reconnecting")
			return x.waitRemote(ctx)
		case <-ticker.C:
			if poller == nil {
				c, err := x.conn.Normal(ctx)
				if err != nil {
					continue
				}
				poller = c
			}
			var st remote.RunStatus
			res, err := poller.Run(ctx, servers.RunnerCommand("status --run "+r.ID), nil)
			if err != nil {
				poller.Close()
				poller = nil
				continue
			}
			if resp, perr := remote.ParseResponse(res.Stdout); perr == nil && resp.Decode(&st) == nil {
				r.FileCount, r.ChangedFiles, r.LogicalBytes, r.ChangedBytes = st.FilesScanned, st.ChangedFiles, st.LogicalBytes, st.ChangedBytes
				r.TransferType = st.TransferType
				x.track.setDone(st.LogicalBytes)
				x.track.setLocation(x.location(st.CurrentSource, st.CurrentPath))
				e.store.Progress(ctx, r)
			}
		}
	}
}

// waitRemote polls a run after the start session was lost.
func (x *execution) waitRemote(ctx context.Context) (*remote.RunStatus, error) {
	deadline := time.Now().Add(12 * time.Hour)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(x.e.PollInterval * 3):
		}
		c, err := x.conn.Normal(ctx)
		if err != nil {
			continue
		}
		if x.client != nil {
			x.client.Close()
		}
		x.client = c
		var st remote.RunStatus
		if err := x.runnerJSON(ctx, "status --run "+x.run.ID, &st); err != nil {
			return nil, err
		}
		switch st.Status {
		case remote.RunReady:
			return &st, nil
		case remote.RunFailed, remote.RunCanceled:
			return nil, &remote.Error{Code: st.ErrorCode, Message: st.Error}
		}
	}
	return nil, &RunError{Code: "REMOTE_TIMEOUT", Message: "the remote run did not finish"}
}

// checkCritical refuses to start a run while the repository is below the
// critical free space threshold.
func (x *execution) checkCritical() error {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(x.e.repo.Root(), &fs); err != nil {
		return nil
	}
	used := (fs.Blocks - fs.Bfree) * uint64(fs.Bsize)
	free := fs.Bavail * uint64(fs.Bsize)
	if used+free == 0 {
		return nil
	}
	pct := int(free * 100 / (used + free))
	if limit := x.e.settings.Get().Storage.CriticalFreePercent; pct < limit {
		return &RunError{Code: repo.CodeRepositoryFull, Message: fmt.Sprintf("only %d %% free in the repository (critical threshold %d %%)", pct, limit)}
	}
	return nil
}

func (x *execution) checkSpace(need int64) error {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(x.e.repo.Root(), &fs); err != nil {
		return nil
	}
	free := int64(fs.Bavail) * int64(fs.Bsize)
	// Package plus objects of the same size plus a safety margin.
	if free < need*2+256<<20 {
		return &RunError{Code: repo.CodeRepositoryFull, Message: fmt.Sprintf("not enough free space in the repository (%s free, %s needed)",
			humanBytes(free), humanBytes(need*2+256<<20))}
	}
	return nil
}

type countingWriter struct {
	w     io.Writer
	n     int64
	onAdd func(int64)
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	c.onAdd(c.n)
	return n, err
}

// download fetches the package with resume and verifies size and checksum.
func (x *execution) download(ctx context.Context, st *remote.RunStatus) error {
	e, r := x.e, x.run
	path := e.repo.PartialPath(r.ID)
	if err := os.MkdirAll(e.repo.Root()+"/temp", 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	var lastErr error
	last := time.Now()
	started := time.Now()
	if info, err := f.Stat(); err == nil {
		x.track.setPhase(StatusDownloading, st.PackageBytes, false, info.Size())
	}
	for attempt := 0; attempt < 3; attempt++ {
		info, _ := f.Stat()
		offset := info.Size()
		if offset >= st.PackageBytes {
			break
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return err
		}
		if attempt > 0 {
			x.warn(ctx, "download_resumed", P{"bytes": offset}, fmt.Sprintf("Resuming download at %s", humanBytes(offset)))
			c, err := x.conn.Normal(ctx)
			if err != nil {
				lastErr = err
				continue
			}
			x.client.Close()
			x.client = c
		}
		cw := &countingWriter{w: f, onAdd: func(n int64) {
			x.track.setDone(offset + n)
			if time.Since(last) > time.Second {
				r.TransferredBytes = offset + n
				e.store.Progress(ctx, r)
				last = time.Now()
			}
		}}
		res, err := x.client.Stream(ctx, servers.RunnerCommand("fetch --run "+r.ID+" --offset "+strconv.FormatInt(offset, 10)), cw)
		if err == nil && res.ExitCode != 0 {
			if resp, perr := remote.ParseResponse(res.Stderr); perr == nil && resp.Error != nil {
				return &remote.Error{Code: resp.Error.Code, Message: resp.Error.Message}
			}
			err = fmt.Errorf("fetch exited with %d", res.ExitCode)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lastErr = err
		if err == nil {
			break
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	info, _ := f.Stat()
	r.TransferredBytes = info.Size()
	e.store.Progress(ctx, r)
	if info.Size() != st.PackageBytes {
		msg := "incomplete download"
		if lastErr != nil {
			msg += ": " + lastErr.Error()
		}
		return &RunError{Code: CodeTransfer, Message: msg, Transient: true}
	}
	x.event(ctx, "download_completed", P{"bytes": info.Size(), "seconds": time.Since(started).Seconds()},
		fmt.Sprintf("Download completed (%s)", humanBytes(info.Size())))
	x.phase(ctx, StatusVerifying)
	rf, err := os.Open(path)
	if err != nil {
		return err
	}
	defer rf.Close()
	h := sha256.New()
	x.track.setPhase(StatusVerifying, st.PackageBytes, false, 0)
	if _, err := io.Copy(h, &countingReader{r: rf, onAdd: x.track.setDone}); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != st.PackageSHA256 {
		os.Remove(path)
		return &RunError{Code: CodeChecksum, Message: "the downloaded package does not match the remote checksum", Transient: true}
	}
	x.event(ctx, "checksum_verified", nil, "Transfer checksum verified")
	return nil
}

func (x *execution) remoteCleanup(ctx context.Context, cancel bool) {
	c, err := x.conn.Normal(ctx)
	if err != nil {
		return
	}
	defer c.Close()
	if cancel {
		c.Run(ctx, servers.RunnerCommand("cancel --run "+x.run.ID), nil)
		time.Sleep(time.Second)
	}
	for i := 0; i < 10; i++ {
		res, err := c.Run(ctx, servers.RunnerCommand("cleanup --run "+x.run.ID), nil)
		if err != nil {
			return
		}
		resp, perr := remote.ParseResponse(res.Stdout)
		if perr != nil || resp.OK || resp.Error == nil || resp.Error.Code != remote.CodeRunActive {
			return
		}
		time.Sleep(time.Second)
	}
}

// applyRetention keeps the newest N unpinned restore points (pinned ones
// do not count) and garbage-collects unreferenced objects.
func (e *Engine) applyRetention(ctx context.Context, j *jobs.Job, runID string) error {
	rps, err := e.store.RestorePoints(ctx, j.ID)
	if err != nil {
		return err
	}
	var keep []string
	normal := 0
	var removed int
	for _, rp := range rps {
		if rp.Pinned {
			keep = append(keep, rp.ID)
			continue
		}
		normal++
		if normal <= j.Retention {
			keep = append(keep, rp.ID)
			continue
		}
		if err := e.store.MarkRestorePointDeleted(ctx, rp.ID); err != nil {
			return err
		}
		e.repo.DeleteRestorePoint(j.ID, rp.ID)
		removed++
	}
	// Corrupt restore points are not counted but their data is kept.
	if corrupt, err := e.store.RestorePointIDs(ctx, j.ID, "corrupt"); err == nil {
		keep = append(keep, corrupt...)
	} else {
		return err
	}
	// Fast path: a full object scan is only needed when restore
	// points were removed, otherwise once a week to catch leftovers.
	e.mu.Lock()
	last := e.lastGC[j.ID]
	e.mu.Unlock()
	gc := &repo.GCResult{}
	if removed > 0 || time.Since(last) > 7*24*time.Hour {
		if gc, err = e.repo.GarbageCollect(ctx, j.ID, keep); err != nil {
			return err
		}
		e.mu.Lock()
		e.lastGC[j.ID] = time.Now()
		e.mu.Unlock()
	}
	if removed > 0 || gc.Removed > 0 {
		e.store.Event(ctx, runID, "info", StatusRetention, "retention_removed", P{"points": removed, "objects": gc.Removed, "bytes": gc.RemovedBytes},
			fmt.Sprintf("Retention removed %d restore point(s); %d objects (%s) freed", removed, gc.Removed, humanBytes(gc.RemovedBytes)))
	} else {
		e.store.Event(ctx, runID, "info", StatusRetention, "retention_completed", nil, "Retention completed")
	}
	return nil
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// SetDocker enables drift checks with the Docker scan store.
func (e *Engine) SetDocker(d *docker.Store) { e.docker = d }
