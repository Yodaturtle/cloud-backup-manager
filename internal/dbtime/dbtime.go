// Package dbtime converts between time.Time and the UTC text representation
// stored in SQLite.
package dbtime

import (
	"database/sql"
	"time"
)

const layout = "2006-01-02T15:04:05.000000000Z"

// Format returns the canonical UTC representation. The fixed width keeps
// lexicographic ordering equal to chronological ordering.
func Format(t time.Time) string { return t.UTC().Format(layout) }

// Now returns the current time formatted for storage.
func Now() string { return Format(time.Now()) }

// Parse parses a stored timestamp. Invalid input yields the zero time.
func Parse(s string) time.Time {
	t, err := time.Parse(layout, s)
	if err == nil {
		return t
	}
	t2, err2 := time.Parse(time.RFC3339Nano, s)
	if err2 != nil {
		return time.Time{}
	}
	return t2.UTC()
}

// ParseNull parses a nullable timestamp column.
func ParseNull(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := Parse(ns.String)
	return &t
}
