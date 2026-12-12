package httpapi

import (
	"context"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"cloudbackupmanager/internal/repo"
)

// StorageUsage splits the used space of the repository file system into
// what the application occupies and what other data uses (the disk may be
// shared with other containers or services).
type StorageUsage struct {
	BackupBytes   int64     `json:"backup_bytes"`   // objects and manifests of existing jobs
	OrphanedBytes int64     `json:"orphaned_bytes"` // data of deleted jobs that was kept
	ExportsBytes  int64     `json:"exports_bytes"`  // download archives
	TempBytes     int64     `json:"temp_bytes"`     // transfers in progress, work files
	AppBytes      int64     `json:"app_bytes"`      // database, logs (same file system only)
	OwnBytes      int64     `json:"own_bytes"`      // everything above
	OtherBytes    int64     `json:"other_bytes"`    // used by other data on the same file system
	SameFSAppData bool      `json:"same_fs_app_data"`
	MeasuredAt    time.Time `json:"measured_at"`
	jobs          map[string]int64
}

var storageCache = struct {
	sync.Mutex
	value   *StorageUsage
	running bool
}{}

const storageCacheTTL = 10 * time.Minute

// storageUsage returns the cached measurement. With force it measures now;
// without wait a missing or stale value is measured in the background and
// the previous one (possibly nil) is returned.
func (a *API) storageUsage(ctx context.Context, force, wait bool) *StorageUsage {
	storageCache.Lock()
	cur := storageCache.value
	fresh := cur != nil && time.Since(cur.MeasuredAt) < storageCacheTTL
	if fresh && !force {
		storageCache.Unlock()
		return cur
	}
	if !wait {
		if !storageCache.running {
			storageCache.running = true
			go func() {
				v := a.measureStorage(context.WithoutCancel(ctx))
				storageCache.Lock()
				storageCache.value, storageCache.running = v, false
				storageCache.Unlock()
			}()
		}
		storageCache.Unlock()
		return cur
	}
	storageCache.Unlock()
	v := a.measureStorage(ctx)
	storageCache.Lock()
	storageCache.value = v
	storageCache.Unlock()
	return v
}

func (a *API) measureStorage(ctx context.Context) *StorageUsage {
	repoDir := RepositoryDir(a.cfg.DataDir)
	m := a.engine.Repo().Measure()
	u := &StorageUsage{ExportsBytes: m.Exports, TempBytes: m.Temp + m.Other, MeasuredAt: time.Now(), jobs: map[string]int64{}}
	known := map[string]bool{}
	if list, err := a.jobs.List(ctx, ""); err == nil {
		for _, j := range list {
			known[j.ID] = true
		}
	}
	for id, n := range m.Jobs {
		if known[id] {
			u.BackupBytes += n
			u.jobs[id] = n
		} else {
			u.OrphanedBytes += n
		}
	}
	// Database and logs count as own data if they live on the same file
	// system as the repository.
	if sameDevice(a.cfg.DataDir, repoDir) {
		u.SameFSAppData = true
		skip := ""
		if rel, err := filepath.Rel(a.cfg.DataDir, repoDir); err == nil && !filepath.IsAbs(rel) && rel != ".." && len(rel) > 0 && rel[0] != '.' {
			skip = repoDir
		}
		u.AppBytes = repo.DirAllocated(a.cfg.DataDir, skip)
	}
	u.OwnBytes = m.Total + u.AppBytes
	info := describeRepository(repoDir, a.settings.Get().Storage)
	if int64(info.UsedBytes) > u.OwnBytes {
		u.OtherBytes = int64(info.UsedBytes) - u.OwnBytes
	}
	return u
}

func sameDevice(a, b string) bool {
	var sa, sb syscall.Stat_t
	if syscall.Stat(a, &sa) != nil || syscall.Stat(b, &sb) != nil {
		return false
	}
	return sa.Dev == sb.Dev
}

// storageMeasuring reports whether a background measurement is running.
func storageMeasuring() bool {
	storageCache.Lock()
	defer storageCache.Unlock()
	return storageCache.running
}
