package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// RotatingFile is a log file writer that starts a new file when the size
// limit is reached or Rotate is called. Old files are kept as name.1 …
// name.N (newest first); keep limits their number, 0 keeps all of them
// (age based removal is left to the caller). Write errors are swallowed
// after reporting once, so a full disk never stops the application from
// logging to stdout.
type RotatingFile struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	keep     int
	f        *os.File
	size     int64
	failed   bool
}

// OpenRotating opens (or creates) path for appending.
func OpenRotating(path string, maxBytes int64, keep int) (*RotatingFile, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	r := &RotatingFile{path: path, maxBytes: maxBytes, keep: keep}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *RotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	r.f, r.size = f, st.Size()
	return nil
}

func (r *RotatingFile) rotate() error {
	r.f.Close()
	r.f = nil
	// Shift only the files that exist, starting with the oldest.
	n := 0
	for {
		if _, err := os.Stat(fmt.Sprintf("%s.%d", r.path, n+1)); err != nil {
			break
		}
		n++
	}
	for i := n; i >= 1; i-- {
		if r.keep > 0 && i >= r.keep {
			os.Remove(fmt.Sprintf("%s.%d", r.path, i))
			continue
		}
		os.Rename(fmt.Sprintf("%s.%d", r.path, i), fmt.Sprintf("%s.%d", r.path, i+1))
	}
	os.Rename(r.path, r.path+".1")
	return r.open()
}

// Rotate starts a new file unless the current one is empty.
func (r *RotatingFile) Rotate() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return r.open()
	}
	if r.size == 0 {
		return nil
	}
	return r.rotate()
}

// Path returns the path of the current file.
func (r *RotatingFile) Path() string { return r.path }

// Write implements io.Writer.
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return len(p), nil
	}
	if r.size+int64(len(p)) > r.maxBytes {
		if err := r.rotate(); err != nil {
			r.f = nil
			return len(p), nil
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	if err != nil && !r.failed {
		r.failed = true
		fmt.Fprintf(os.Stderr, "log file write failed: %v\n", err)
	}
	return len(p), nil
}

// Close closes the file.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	return r.f.Close()
}
