package httpapi

import (
	"sync"
	"time"
)

// serverOp is a long-running action on a server (helper installation,
// update, repair or removal, or a restore), shown in the server views while
// it runs so that every page can tell that something is in progress.
type serverOp struct {
	Kind      string     `json:"kind"`
	StartedAt *time.Time `json:"started_at,omitempty"`
}

// serverOps tracks the helper actions running in this process.
type serverOps struct {
	mu sync.Mutex
	m  map[string]serverOp
}

// begin marks an action as running; false if another one already runs.
func (o *serverOps) begin(id, kind string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string]serverOp{}
	}
	if _, busy := o.m[id]; busy {
		return false
	}
	now := time.Now().UTC()
	o.m[id] = serverOp{Kind: kind, StartedAt: &now}
	return true
}

func (o *serverOps) end(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.m, id)
}

func (o *serverOps) get(id string) (serverOp, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	op, ok := o.m[id]
	return op, ok
}
