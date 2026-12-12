package remote

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Error code of a failed artifact.
const CodeArtifactFailed = "ARTIFACT_FAILED"

// prepareArtifacts runs the artifact commands and returns the outputs as
// sources plus a cleanup function that must always run.
func (b *backup) prepareArtifacts() ([]PlanSource, func(), error) {
	var sources []PlanSource
	var created []PlanArtifact
	cleanup := func() {
		for _, a := range created {
			if a.CleanupCommand == "" {
				continue
			}
			if code, err := runHook(a.CleanupCommand, a.TimeoutSec); err != nil {
				b.warn("cleanup of artifact %q failed (exit code %d)", a.Name, code)
			}
		}
	}
	for _, a := range b.plan.Artifacts {
		if a.OutputPath != "" {
			if err := os.MkdirAll(filepath.Dir(a.OutputPath), 0o700); err != nil {
				return sources, cleanup, Errf(CodeArtifactFailed, "cannot create the directory of artifact %q", a.Name)
			}
		}
		created = append(created, a) // cleanup also after a failed command
		code, err := runHook(a.Command, a.TimeoutSec)
		if err == nil && a.OutputPath != "" {
			if _, serr := os.Lstat(a.OutputPath); serr != nil {
				err = serr
			}
		}
		if err != nil {
			if a.Critical {
				return sources, cleanup, Errf(CodeArtifactFailed, "artifact %q failed (exit code %d)", a.Name, code)
			}
			b.warn("artifact %q failed (exit code %d) and is skipped", a.Name, code)
			continue
		}
		if a.OutputPath == "" {
			// A command without output (e.g. a freeze or a dump into a
			// path that is backed up anyway).
			b.st.Events = append(b.st.Events, StatusEvent{Code: "command_run", Name: a.Name})
			continue
		}
		b.st.Events = append(b.st.Events, StatusEvent{Code: "artifact_created", Name: a.Name})
		sources = append(sources, PlanSource{SourceID: a.ArtifactID, Type: "filesystem", Path: a.OutputPath, Recursive: true,
			Critical: a.Critical, MissingPolicy: "fail", Excludes: []string{}})
	}
	return sources, cleanup, nil
}

// applyPriority lowers CPU and I/O priority for VPS-friendly backups.
// Child processes (hooks, artifacts) inherit it.
func applyPriority(p string) {
	if p != "low" {
		return
	}
	syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
	const ioprioClassBE, ioprioWhoProcess = 2, 1
	unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, 0, uintptr(ioprioClassBE<<13|7))
}
