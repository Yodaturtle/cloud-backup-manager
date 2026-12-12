package remote

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// Env is the execution environment of a helper command. Tests use a
// temporary root and a fake effective UID; production uses DefaultEnv.
type Env struct {
	Root    string // prefix for all paths ("" in production)
	Geteuid func() int
	Stdout  io.Writer
	// Stderr receives errors of commands that stream raw data on stdout.
	Stderr  io.Writer
	Version string
	// Protocol is the helper protocol version.
	Protocol int
	// CheckOwnership enables root-ownership checks of installed files.
	CheckOwnership bool
	// DockerBin overrides the Docker CLI (tests); empty means PATH lookup.
	DockerBin string
}

func (e Env) path(p string) string { return filepath.Join(e.Root, p) }

// Paths used by the helper, relative to Env.Root.
func (e Env) jobsDir() string    { return e.path(ConfigDir + "/jobs") }
func (e Env) stateJobs() string  { return e.path(StateDir + "/jobs") }
func (e Env) stagingDir() string { return e.path(StateDir + "/staging") }

func (e Env) requireRoot() error {
	if e.Geteuid() != 0 {
		return Errf(CodeNotRoot, "the helper must run as root (via sudo)")
	}
	return nil
}

// fileCheck verifies type, owner and permissions of an installed path.
func (e Env) fileCheck(id, p string, dir bool, perm os.FileMode) HealthCheck {
	st, err := os.Lstat(e.path(p))
	if err != nil {
		return HealthCheck{ID: id, Status: "error", Detail: "missing"}
	}
	if st.Mode()&os.ModeSymlink != 0 || st.IsDir() != dir {
		return HealthCheck{ID: id, Status: "error", Detail: "unexpected file type"}
	}
	if st.Mode().Perm() != perm {
		return HealthCheck{ID: id, Status: "error", Detail: fmt.Sprintf("mode %04o, expected %04o", st.Mode().Perm(), perm)}
	}
	if e.CheckOwnership {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && (sys.Uid != 0 || sys.Gid != 0) {
			return HealthCheck{ID: id, Status: "error", Detail: "not owned by root:root"}
		}
	}
	return HealthCheck{ID: id, Status: "ok"}
}

// installationChecks verifies the installed file layout.
func (e Env) installationChecks() []HealthCheck {
	return []HealthCheck{
		e.fileCheck("install_dir", InstallDir, true, 0o755),
		e.fileCheck("runner_binary", RunnerPath, false, 0o755),
		e.fileCheck("admin_binary", AdminPath, false, 0o700),
		e.fileCheck("config_dir", ConfigDir, true, 0o700),
		e.fileCheck("jobs_dir", ConfigDir+"/jobs", true, 0o700),
		e.fileCheck("state_dir", StateDir, true, 0o700),
		e.fileCheck("state_jobs_dir", StateDir+"/jobs", true, 0o700),
		e.fileCheck("staging_dir", StateDir+"/staging", true, 0o700),
	}
}

func worst(checks []HealthCheck) string {
	st := "ok"
	for _, c := range checks {
		if c.Status == "error" {
			return "error"
		}
		if c.Status == "warning" {
			st = "warning"
		}
	}
	return st
}

func (e Env) versionInfo() VersionInfo {
	return VersionInfo{Version: e.Version, Protocol: e.Protocol, Arch: runtime.GOARCH, OS: runtime.GOOS}
}

func (e Env) jobCount() int {
	entries, err := os.ReadDir(e.jobsDir())
	if err != nil {
		return 0
	}
	n := 0
	for _, en := range entries {
		if name, ok := cutSuffix(en.Name(), ".json"); ok && ValidUUID(name) && en.Type().IsRegular() {
			n++
		}
	}
	return n
}

func cutSuffix(s, suffix string) (string, bool) {
	if len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix {
		return s[:len(s)-len(suffix)], true
	}
	return s, false
}

// writeProbe writes, syncs, reads back and removes a random file in the
// staging area and returns its content.
func (e Env) writeProbe(size int) ([]byte, string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return nil, "", err
	}
	f, err := os.CreateTemp(e.stagingDir(), ".probe-")
	if err != nil {
		return nil, "", err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return nil, "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, "", err
	}
	f.Close()
	back, err := os.ReadFile(name)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(back)
	if hex.EncodeToString(sum[:]) != sha256Hex(data) {
		return nil, "", errors.New("read back data differs")
	}
	return back, hex.EncodeToString(sum[:]), nil
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func freeBytes(p string) uint64 {
	var fs syscall.Statfs_t
	if syscall.Statfs(p, &fs) != nil {
		return 0
	}
	return fs.Bavail * uint64(fs.Bsize)
}
