package engine

import (
	"context"
	"fmt"
	"syscall"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/notify"
	"cloudbackupmanager/internal/repo"
	"cloudbackupmanager/internal/repokeys"
	"cloudbackupmanager/internal/transport"
)

// SetTransport sets the store of the transport identity that remote
// servers encrypt backup packages to. Backups cannot run without it.
func (e *Engine) SetTransport(t *transport.Store) { e.transport = t }

// SetNotifier enables e-mail notifications.
func (e *Engine) SetNotifier(n *notify.Notifier) { e.notify = n }

// SetKeys enables repository encryption at rest.
func (e *Engine) SetKeys(k *repokeys.Store) {
	e.keys = k
	e.repo.SetKeys(k)
}

func (e *Engine) jobMessage(ctx context.Context, jobID, detail, link string) notify.Message {
	name := jobID
	if j, err := e.jobs.Get(ctx, jobID); err == nil {
		name = j.Name + " (" + j.ServerName + ")"
	}
	return notify.Message{Entity: name, Detail: detail, Link: link}
}

// JobEncryption describes the encryption state of a job's repository.
type JobEncryption struct {
	Enabled    bool `json:"enabled"`
	Converting bool `json:"converting"`
}

// Encryption returns the encryption state of a job.
func (e *Engine) Encryption(ctx context.Context, jobID string) JobEncryption {
	e.mu.Lock()
	converting := e.encrypting[jobID]
	e.mu.Unlock()
	return JobEncryption{Enabled: e.keys != nil && e.keys.Has(ctx, jobID), Converting: converting}
}

// EncryptJob creates a key for a job and converts its existing objects in
// the background. New objects are encrypted immediately.
func (e *Engine) EncryptJob(ctx context.Context, a audit.Actor, jobID string) error {
	if e.keys == nil {
		return &RunError{Code: "ENCRYPTION_UNAVAILABLE", Message: "repository encryption is not available"}
	}
	if _, err := e.jobs.Get(ctx, jobID); err != nil {
		return err
	}
	e.mu.Lock()
	if e.encrypting[jobID] {
		e.mu.Unlock()
		return &RunError{Code: "ENCRYPTION_RUNNING", Message: "the repository of this job is already being encrypted"}
	}
	e.encrypting[jobID] = true
	e.mu.Unlock()
	key, err := e.keys.Create(ctx, jobID)
	if err != nil {
		e.mu.Lock()
		delete(e.encrypting, jobID)
		e.mu.Unlock()
		return err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer func() {
			e.mu.Lock()
			delete(e.encrypting, jobID)
			e.mu.Unlock()
			e.poke()
		}()
		// Do not convert while a backup of the job writes objects.
		for {
			active, _ := e.store.Active(context.Background(), jobID)
			running := false
			e.mu.Lock()
			for id := range e.running {
				if r, err := e.store.Get(context.Background(), id); err == nil && r.JobID == jobID {
					running = true
				}
			}
			e.mu.Unlock()
			if !active && !running {
				break
			}
			time.Sleep(2 * time.Second)
		}
		n, err := e.repo.EncryptObjects(jobID, key, func() bool { return false })
		// Encrypted objects have a different size on disk.
		if e.store.resetStoredBytes(context.Background(), jobID) == nil {
			e.RefreshChain(context.Background(), jobID)
		}
		meta := map[string]any{"converted_objects": n}
		if err != nil {
			meta["error"] = err.Error()
		}
		e.audit.Record(context.Background(), audit.Event{Actor: a, Action: "repository.encrypted", Category: audit.CategoryConfiguration,
			EntityType: "job", EntityID: jobID, Success: err == nil, Metadata: meta})
	}()
	return nil
}

// checkRepositorySpace raises or resolves the low-space notification.
func (e *Engine) checkRepositorySpace(ctx context.Context) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(e.repo.Root(), &fs); err != nil {
		return
	}
	used := (fs.Blocks - fs.Bfree) * uint64(fs.Bsize)
	free := fs.Bavail * uint64(fs.Bsize)
	if used+free == 0 {
		return
	}
	pct := int(free * 100 / (used + free))
	st := e.settings.Get().Storage
	if pct < st.WarningFreePercent {
		e.notify.Raise(ctx, "repository_low_space", "repository", "local", notify.Message{Entity: e.repo.Root(),
			Detail: fmt.Sprintf("%d %% free (warning below %d %%, critical below %d %%)", pct, st.WarningFreePercent, st.CriticalFreePercent),
			Link:   "/repository"})
	} else {
		e.notify.Resolve(ctx, "repository_low_space", "repository", "local", notify.Message{Entity: e.repo.Root(), Link: "/repository"})
	}
}

// CollectGarbage runs a full garbage collection for a job on request.
func (e *Engine) CollectGarbage(ctx context.Context, a audit.Actor, jobID string) (*repo.GCResult, error) {
	if active, err := e.store.Active(ctx, jobID); err != nil {
		return nil, err
	} else if active {
		return nil, &RunError{Code: CodeAlreadyActive, Message: "the job is queued or running"}
	}
	var keep []string
	for _, status := range []string{"available", "corrupt"} {
		ids, err := e.store.RestorePointIDs(ctx, jobID, status)
		if err != nil {
			return nil, err
		}
		keep = append(keep, ids...)
	}
	gc, err := e.repo.GarbageCollect(ctx, jobID, keep)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.lastGC[jobID] = time.Now()
	e.mu.Unlock()
	e.audit.Record(ctx, audit.Event{Actor: a, Action: "repository.gc", Category: audit.CategoryBackup, EntityType: "job", EntityID: jobID,
		Success: true, Metadata: map[string]any{"objects": gc.Removed, "bytes": gc.RemovedBytes}})
	return gc, nil
}
