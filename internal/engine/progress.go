package engine

import (
	"io"
	"sync"
	"time"
)

// Progress describes the current phase of a running backup for progress
// bars. Percent is -1 when no total is known (first run while scanning).
type Progress struct {
	Phase      string    `json:"phase"`
	Done       int64     `json:"done"`
	Total      int64     `json:"total"`
	Percent    float64   `json:"percent"`
	Estimated  bool      `json:"estimated"` // total derived from the previous run
	RateBps    float64   `json:"rate_bps"`
	ETASeconds int64     `json:"eta_seconds"` // -1 = unknown
	Started    time.Time `json:"phase_started_at"`
	// Items are files/objects of the phase (e.g. objects taken over into
	// the repository); 0 = not counted.
	ItemsDone  int64 `json:"items_done,omitempty"`
	ItemsTotal int64 `json:"items_total,omitempty"`
	// Location: where the scan currently is.
	Location *Location `json:"location,omitempty"`
	// Step within the phase (ingest: objects, manifest, sync, verify).
	Step string `json:"step,omitempty"`
}

// Location names the source being scanned as the user picked it (stack,
// container, volume, manual path or command output) and the directory.
type Location struct {
	Kind string `json:"kind"` // stack, container, volume, manual, command
	Name string `json:"name"`
	Path string `json:"path"`
}

// tracker holds the in-memory progress of one active run.
type tracker struct {
	mu                    sync.Mutex
	phase                 string
	started               time.Time
	base                  int64 // bytes already present when the phase started (resume)
	done                  int64
	total                 int64
	estimated             bool
	itemsDone, itemsTotal int64
	location              *Location
	step                  string
	bytesFrozen           bool // the current step has no byte measure
}

func (t *tracker) setPhase(phase string, total int64, estimated bool, base int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.phase, t.started, t.total, t.estimated, t.base, t.done = phase, time.Now(), total, estimated, base, base
	t.itemsDone, t.itemsTotal, t.location, t.step, t.bytesFrozen = 0, 0, nil, "", false
}

// setStep starts a step within the phase. Steps after the first one have no
// byte measure: only their item count is shown.
func (t *tracker) setStep(step string, keepBytes bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.step, t.itemsDone, t.itemsTotal, t.bytesFrozen = step, 0, 0, !keepBytes
	if !keepBytes {
		t.done, t.total, t.base, t.started = 0, 0, 0, time.Now()
	}
}

func (t *tracker) setItems(done, total int64) {
	t.mu.Lock()
	t.itemsDone, t.itemsTotal = done, total
	t.mu.Unlock()
}

func (t *tracker) setItemsDone(n int64) {
	t.mu.Lock()
	t.itemsDone = n
	t.mu.Unlock()
}

func (t *tracker) setLocation(l *Location) {
	t.mu.Lock()
	t.location = l
	t.mu.Unlock()
}

func (t *tracker) setDone(n int64) {
	t.mu.Lock()
	if !t.bytesFrozen {
		t.done = n
	}
	t.mu.Unlock()
}

func (t *tracker) snapshot() *Progress {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := &Progress{Phase: t.phase, Done: t.done, Total: t.total, Percent: -1, Estimated: t.estimated, ETASeconds: -1, Started: t.started,
		ItemsDone: t.itemsDone, ItemsTotal: t.itemsTotal, Location: t.location, Step: t.step}
	if t.total > 0 {
		p.Percent = float64(t.done) / float64(t.total) * 100
	}
	// With many small files the work depends on the number of files more
	// than on bytes: the further of both measures counts.
	if t.itemsTotal > 0 {
		if items := float64(t.itemsDone) / float64(t.itemsTotal) * 100; items > p.Percent {
			p.Percent = items
		}
	}
	if p.Percent > 100 {
		p.Percent = 100
	}
	// An estimate never claims to be finished before the phase is.
	if t.estimated && p.Percent > 99 {
		p.Percent = 99
	}
	el := time.Since(t.started).Seconds()
	if el >= 1 && t.done > t.base {
		p.RateBps = float64(t.done-t.base) / el
	}
	// Remaining time from the share of work done so far (bytes or files,
	// whichever is further), not from the byte rate alone, which is far
	// too low while many small files are processed.
	if el >= 2 && p.Percent >= 1 && p.Percent < 100 {
		startPct := 0.0
		if t.total > 0 && t.base > 0 && t.itemsTotal == 0 {
			startPct = float64(t.base) / float64(t.total) * 100
		}
		if p.Percent > startPct {
			p.ETASeconds = int64(el * (100 - p.Percent) / (p.Percent - startPct))
		}
	}
	return p
}

// countingReader reports the number of bytes read so far.
type countingReader struct {
	r     io.Reader
	n     int64
	onAdd func(int64)
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.onAdd(c.n)
	return n, err
}

// ActiveProgress returns the progress of a running run, or nil.
func (e *Engine) ActiveProgress(runID string) *Progress {
	e.mu.Lock()
	ar := e.running[runID]
	e.mu.Unlock()
	if ar == nil || ar.track == nil {
		return nil
	}
	p := ar.track.snapshot()
	if p.Phase == "" {
		return nil
	}
	return p
}

// AttachProgress fills the progress of active runs in a list.
func (e *Engine) AttachProgress(runs ...*Run) {
	for _, r := range runs {
		if r != nil && !Terminal(r.Status) {
			r.Progress = e.ActiveProgress(r.ID)
		}
	}
}

// usageCache avoids walking a job's repository directory on every page
// load (the job page is polled while a backup runs).
var usageCache = struct {
	sync.Mutex
	at     map[string]time.Time
	values map[string]int64
}{at: map[string]time.Time{}, values: map[string]int64{}}

// JobUsageCached returns the job's repository usage, measured at most every
// five minutes.
func (e *Engine) JobUsageCached(id string) int64 {
	usageCache.Lock()
	defer usageCache.Unlock()
	if t, ok := usageCache.at[id]; ok && time.Since(t) < 5*time.Minute {
		return usageCache.values[id]
	}
	v := e.repo.Usage(id)
	usageCache.at[id], usageCache.values[id] = time.Now(), v
	return v
}

// location describes the source with the given id as the user picked it.
func (x *execution) location(sourceID, path string) *Location {
	if sourceID == "" || path == "" || x.job == nil {
		return nil
	}
	for _, s := range x.job.Sources {
		if s.ID != sourceID {
			continue
		}
		switch o := s.Origin; {
		case o != nil && o.Project != "":
			return &Location{Kind: "stack", Name: o.Project, Path: path}
		case o != nil && o.Container != "":
			return &Location{Kind: "container", Name: o.Container, Path: path}
		case o != nil && o.Volume != "":
			return &Location{Kind: "volume", Name: o.Volume, Path: path}
		default:
			return &Location{Kind: "manual", Name: s.Path, Path: path}
		}
	}
	for _, a := range x.job.Artifacts {
		if a.ArtifactID == sourceID {
			return &Location{Kind: "command", Name: a.Name, Path: path}
		}
	}
	return &Location{Kind: "manual", Name: path, Path: path}
}
