// Package audit records and queries security relevant events.
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"strings"

	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/logging"
)

// Categories used for filtering in the activity view.
const (
	CategorySecurity      = "security"
	CategoryConfiguration = "configuration"
	CategoryBackup        = "backup"
	CategoryRestore       = "restore"
	CategorySystem        = "system"
)

// Actor identifies who triggered an event.
type Actor struct {
	UserID   string
	Username string
	SourceIP string
}

// Event is a single audit record.
type Event struct {
	Actor      Actor
	Action     string
	Category   string
	EntityType string
	EntityID   string
	Success    bool
	Metadata   map[string]any
}

// Entry is an audit record as returned to the API.
type Entry struct {
	ID         string         `json:"id"`
	CreatedAt  string         `json:"created_at"`
	UserID     string         `json:"user_id,omitempty"`
	Username   string         `json:"username"`
	SourceIP   string         `json:"source_ip"`
	Action     string         `json:"action"`
	Category   string         `json:"category"`
	EntityType string         `json:"entity_type"`
	EntityID   string         `json:"entity_id"`
	Result     string         `json:"result"`
	Metadata   map[string]any `json:"metadata"`
}

// Recorder persists audit events.
type Recorder struct {
	db  *sql.DB
	log *slog.Logger
}

// NewRecorder creates a recorder.
func NewRecorder(db *sql.DB, log *slog.Logger) *Recorder { return &Recorder{db: db, log: log} }

// Record stores an event. A failed audit write is logged as an error; it
// does not abort the already completed operation it describes.
func (r *Recorder) Record(ctx context.Context, e Event) {
	result := "failure"
	if e.Success {
		result = "success"
	}
	meta, _ := json.Marshal(sanitizeMetadata(e.Metadata))
	var userID sql.NullString
	if e.Actor.UserID != "" {
		userID = sql.NullString{String: e.Actor.UserID, Valid: true}
	}
	_, err := r.db.ExecContext(context.WithoutCancel(ctx), `INSERT INTO audit_events
		(id, created_at, user_id, username, source_ip, action, category, entity_type, entity_id, result, metadata_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ids.New(), dbtime.Now(), userID, e.Actor.Username, e.Actor.SourceIP, e.Action, e.Category,
		e.EntityType, e.EntityID, result, string(meta))
	if err != nil {
		r.log.Error("audit write failed", "action", e.Action, "error", err)
	}
}

func sanitizeMetadata(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if logging.IsSensitiveKey(k) {
			continue
		}
		if s, ok := v.(string); ok {
			v = logging.Sanitize(s)
		}
		out[k] = v
	}
	return out
}

// Filter narrows an audit query. Before is an exclusive cursor (entry id).
type Filter struct {
	Category string
	// ExcludeCategory hides one category (used for role based visibility).
	ExcludeCategory string
	Result          string
	EntityType      string
	EntityID        string
	Search          string
	Before          string
	Limit           int
}

// List returns entries newest first and the cursor for the next page.
func (r *Recorder) List(ctx context.Context, f Filter) ([]Entry, string, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	var where []string
	var args []any
	add := func(cond string, v any) { where = append(where, cond); args = append(args, v) }
	if f.Category != "" {
		add("category = ?", f.Category)
	}
	if f.ExcludeCategory != "" {
		add("category <> ?", f.ExcludeCategory)
	}
	if f.Result != "" {
		add("result = ?", f.Result)
	}
	if f.EntityType != "" {
		add("entity_type = ?", f.EntityType)
	}
	if f.EntityID != "" {
		add("entity_id = ?", f.EntityID)
	}
	if f.Before != "" {
		add("id < ?", f.Before)
	}
	if f.Search != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Search) + "%"
		where = append(where, `(action LIKE ? ESCAPE '\' OR username LIKE ? ESCAPE '\' OR metadata_json LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like)
	}
	q := `SELECT id, created_at, COALESCE(user_id, ''), username, source_ip, action, category, entity_type, entity_id, result, metadata_json FROM audit_events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit+1)
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var meta string
		if err := rows.Scan(&e.ID, &e.CreatedAt, &e.UserID, &e.Username, &e.SourceIP, &e.Action, &e.Category,
			&e.EntityType, &e.EntityID, &e.Result, &meta); err != nil {
			return nil, "", err
		}
		e.CreatedAt = dbtime.Format(dbtime.Parse(e.CreatedAt))
		if err := json.Unmarshal([]byte(meta), &e.Metadata); err != nil || e.Metadata == nil {
			e.Metadata = map[string]any{}
		}
		out = append(out, e)
	}
	next := ""
	if len(out) > f.Limit {
		out = out[:f.Limit]
		next = out[len(out)-1].ID
	}
	return out, next, rows.Err()
}
