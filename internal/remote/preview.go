package remote

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

// PreviewScan estimates what a job would back up; no payload
// is created.
type PreviewScan struct {
	Files       int64           `json:"files"`
	Dirs        int64           `json:"dirs"`
	Symlinks    int64           `json:"symlinks"`
	Special     int64           `json:"special"`
	Bytes       int64           `json:"bytes"`
	Sources     []PreviewSource `json:"sources"`
	Mountpoints []string        `json:"mountpoints"`
	Unreadable  []string        `json:"unreadable"`
	Truncated   bool            `json:"truncated"`
	Seconds     float64         `json:"seconds"`
}

// PreviewSource are the figures of one source.
type PreviewSource struct {
	Path    string `json:"path"`
	Files   int64  `json:"files"`
	Bytes   int64  `json:"bytes"`
	Missing bool   `json:"missing"`
}

const (
	previewLimit    = 60 * time.Second
	previewMaxItems = 2_000_000
)

func (e Env) previewScan(file string) (any, error) {
	clean := filepath.Clean(e.path(file))
	if filepath.Dir(clean) != e.stagingDir() {
		return nil, Errf(CodeUsage, "the plan file must be located directly in %s", StateDir+"/staging")
	}
	raw, err := os.ReadFile(clean)
	os.Remove(clean)
	if err != nil {
		return nil, Errf(CodeInvalidJob, "plan file cannot be read")
	}
	var plan Plan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return nil, Errf(CodeInvalidJob, "plan is invalid: %v", err)
	}
	if err := plan.Validate(); err != nil {
		return nil, Errf(CodeInvalidJob, "plan is invalid: %v", err)
	}
	started := time.Now()
	pv := &PreviewScan{Sources: []PreviewSource{}, Mountpoints: []string{}, Unreadable: []string{}}
	// Followed stacks: the parts the next run would add.
	if added, _, _ := e.stackSources(context.Background(), &plan, plan.Sources); len(added) > 0 {
		plan.Sources = append(plan.Sources, added...)
	}
	seen := map[string]bool{}
	for _, src := range plan.Sources {
		ps := PreviewSource{Path: src.Path}
		var excludes []*regexp.Regexp
		for _, x := range src.Excludes {
			re, _ := compileExclude(x)
			excludes = append(excludes, re)
		}
		fi, err := os.Lstat(src.Path)
		if err == nil && fi.Mode()&fs.ModeSymlink != 0 && src.FollowSymlinks {
			if t, terr := os.Stat(src.Path); terr == nil {
				fi = t
			}
		}
		if err != nil {
			ps.Missing = true
			pv.Sources = append(pv.Sources, ps)
			continue
		}
		var rootDev uint64
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			rootDev = uint64(st.Dev)
		}
		var walk func(p string, fi fs.FileInfo, isRoot bool)
		walk = func(p string, fi fs.FileInfo, isRoot bool) {
			if pv.Truncated || ExcludedBySystem(p) || seen[p] {
				return
			}
			if time.Since(started) > previewLimit || pv.Files+pv.Dirs > previewMaxItems {
				pv.Truncated = true
				return
			}
			if !isRoot {
				rel := relTo(src.Path, p)
				for _, re := range excludes {
					if re.MatchString(rel) {
						return
					}
				}
			}
			seen[p] = true
			switch {
			case fi.Mode().IsRegular():
				pv.Files++
				pv.Bytes += fi.Size()
				ps.Files++
				ps.Bytes += fi.Size()
				return
			case fi.Mode()&fs.ModeSymlink != 0:
				pv.Symlinks++
				return
			case !fi.IsDir():
				pv.Special++
				return
			}
			pv.Dirs++
			if !src.Recursive && !isRoot {
				return
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && uint64(st.Dev) != rootDev {
				if len(pv.Mountpoints) < 50 {
					pv.Mountpoints = append(pv.Mountpoints, p)
				}
				if src.OneFilesystem {
					return
				}
			}
			children, err := sortedDir(p)
			if err != nil && len(pv.Unreadable) < 50 {
				pv.Unreadable = append(pv.Unreadable, p)
			}
			for _, c := range children {
				cp := filepath.Join(p, c.Name())
				cfi, err := os.Lstat(cp)
				if err != nil {
					continue
				}
				if cfi.Mode()&fs.ModeSymlink != 0 && src.FollowSymlinks {
					if t, err := os.Stat(cp); err == nil && !t.IsDir() {
						cfi = t
					}
				}
				walk(cp, cfi, false)
			}
		}
		walk(src.Path, fi, true)
		pv.Sources = append(pv.Sources, ps)
	}
	pv.Seconds = time.Since(started).Seconds()
	return pv, nil
}
