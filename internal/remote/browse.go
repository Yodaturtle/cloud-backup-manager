package remote

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

// DirEntry is one row of the remote file browser.
type DirEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Type    string `json:"type"` // dir, file, symlink, other
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	User    string `json:"user"`
	Group   string `json:"group"`
	MtimeNs int64  `json:"mtime_ns"`
	Link    string `json:"link,omitempty"`
	// System marks virtual or excluded areas that cannot be selected.
	System bool `json:"system"`
}

// DirListing is the result of list-dir.
type DirListing struct {
	Path      string     `json:"path"`
	Entries   []DirEntry `json:"entries"`
	Total     int        `json:"total"`
	Truncated bool       `json:"truncated"`
}

// maxListing bounds one listing; the browser loads lazily.
const maxListing = 5000

// ValidBrowsePath reports whether p is an absolute, normalized path for the
// file browser.
func ValidBrowsePath(p string) bool { return validBrowsePath(p) && !strings.ContainsAny(p, "\x00\n") }

func validBrowsePath(p string) bool {
	return len(p) > 0 && len(p) <= 4096 && p[0] == '/' && path.Clean(p) == p
}

// listDir runs as root in the privileged session (backup-admin list-dir).
func (e Env) listDir(p string) (any, error) {
	full := e.path(p)
	fi, err := os.Stat(full)
	if err != nil {
		return nil, Errf(CodeSourceMissing, "%s does not exist", p)
	}
	if !fi.IsDir() {
		return nil, Errf(CodeUsage, "%s is not a directory", p)
	}
	entries, err := sortedDir(full)
	if err != nil && len(entries) == 0 {
		return nil, Errf(CodeIO, "%s cannot be read: %v", p, err)
	}
	names := &nameCache{users: map[uint32]string{}, groups: map[uint32]string{}}
	out := DirListing{Path: p, Entries: []DirEntry{}, Total: len(entries)}
	for _, en := range entries {
		if len(out.Entries) >= maxListing {
			out.Truncated = true
			break
		}
		cp := path.Join(p, en.Name())
		info, err := os.Lstat(filepath.Join(full, en.Name()))
		if err != nil {
			continue
		}
		d := DirEntry{Name: en.Name(), Path: cp, Size: info.Size(), Mode: uint32(info.Mode().Perm()),
			MtimeNs: info.ModTime().UnixNano(), System: ExcludedBySystem(cp)}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			d.User, d.Group = names.user(st.Uid), names.group(st.Gid)
		}
		switch {
		case info.IsDir():
			d.Type, d.Size = "dir", 0
		case info.Mode().IsRegular():
			d.Type = "file"
		case info.Mode()&fs.ModeSymlink != 0:
			d.Type = "symlink"
			d.Link, _ = os.Readlink(filepath.Join(full, en.Name()))
			if t, err := os.Stat(filepath.Join(full, en.Name())); err == nil && t.IsDir() {
				d.Type = "symlink_dir"
			}
		default:
			d.Type = "other"
		}
		out.Entries = append(out.Entries, d)
	}
	return out, nil
}
