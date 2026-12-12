// Package ids generates entity identifiers.
package ids

import "github.com/google/uuid"

// New returns a UUIDv7 string. UUIDv7 is globally unique and time sortable.
func New() string {
	id, err := uuid.NewV7()
	if err != nil {
		// NewV7 only fails if the system random source fails. Continuing
		// without secure randomness would be unsafe.
		panic("ids: cannot generate UUIDv7: " + err.Error())
	}
	return id.String()
}

// Valid reports whether s is a canonical UUID string.
func Valid(s string) bool {
	if len(s) != 36 {
		return false
	}
	_, err := uuid.Parse(s)
	return err == nil
}
