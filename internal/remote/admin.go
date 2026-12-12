package remote

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxJobFile limits the size of a job definition.
const maxJobFile = 1 << 20

// JobDefinition is the root-owned job plan read by the runner: the
// envelope with the source and option fields.
type JobDefinition struct {
	Format   int    `json:"format"`
	JobID    string `json:"job_id"`
	Revision int    `json:"revision"`
	PlanHash string `json:"plan_hash"`
	// Recipient is the age/X25519 public key of the central application.
	// The runner encrypts packages for this job to this key only; the
	// recipient passed on the command line must match it.
	Recipient string          `json:"recipient"`
	Plan      json.RawMessage `json:"plan"`
}

// AdminMain implements backup-admin (privileged context only).
//
//	backup-admin version
//	backup-admin verify-installation
//	backup-admin install-job --file <path inside the staging area>
//	backup-admin remove-job  --job <uuid>
//	backup-admin list-jobs
//	backup-admin list-dir    --path <absolute directory>
//	backup-admin docker-scan --root <project layout root or /dev/null>
//	backup-admin compose-analyze --file <compose file> --root <profile root>
//	backup-admin restore-init    --restore <uuid>
//	backup-admin restore         --restore <uuid> --package <upload> --sha256 <hash> --mode preview|apply
//	backup-admin restore-cleanup --restore <uuid>
func AdminMain(args []string, env Env) int {
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	data, err := adminCommand(cmd, args[min(1, len(args)):], env)
	write(env.Stdout, "admin "+cmd, env.Version, env.Protocol, data, err)
	return exitCode(err)
}

func adminCommand(cmd string, args []string, env Env) (any, error) {
	if cmd != "version" {
		if err := env.requireRoot(); err != nil {
			return nil, err
		}
	}
	switch cmd {
	case "version":
		if len(args) != 0 {
			return nil, Errf(CodeUsage, "version takes no arguments")
		}
		return env.versionInfo(), nil
	case "verify-installation":
		if len(args) != 0 {
			return nil, Errf(CodeUsage, "verify-installation takes no arguments")
		}
		checks := env.installationChecks()
		if worst(checks) == "error" {
			b, _ := json.Marshal(checks)
			return nil, Errf(CodeInstallation, "installation check failed: %s", b)
		}
		return map[string]any{"checks": checks}, nil
	case "install-job":
		f, err := parseFlags(args, map[string]func(string) bool{"file": func(s string) bool { return strings.HasPrefix(s, "/") }})
		if err != nil {
			return nil, err
		}
		return env.installJob(f["file"])
	case "remove-job":
		f, err := parseFlags(args, map[string]func(string) bool{"job": ValidUUID})
		if err != nil {
			return nil, err
		}
		err = os.Remove(filepath.Join(env.jobsDir(), f["job"]+".json"))
		if os.IsNotExist(err) {
			return nil, Errf(CodeJobNotFound, "job %s is not installed", f["job"])
		}
		if err != nil {
			return nil, Errf(CodeIO, "cannot remove job: %v", err)
		}
		os.RemoveAll(filepath.Join(env.stateJobs(), f["job"]))
		return map[string]string{"job_id": f["job"]}, nil
	case "list-dir":
		f, err := parseFlags(args, map[string]func(string) bool{"path": validBrowsePath})
		if err != nil {
			return nil, err
		}
		return env.listDir(f["path"])
	case "docker-scan":
		f, err := parseFlags(args, map[string]func(string) bool{"root": validBrowsePath})
		if err != nil {
			return nil, err
		}
		return env.dockerScan(f["root"])
	case "compose-analyze":
		f, err := parseFlags(args, map[string]func(string) bool{"file": validBrowsePath, "root": validBrowsePath})
		if err != nil {
			return nil, err
		}
		return env.composeAnalyze(f["file"], f["root"])
	case "restore-init", "restore-cleanup":
		f, err := parseFlags(args, map[string]func(string) bool{"restore": ValidUUID})
		if err != nil {
			return nil, err
		}
		if cmd == "restore-init" {
			return env.restoreInit(f["restore"])
		}
		return env.restoreCleanup(f["restore"])
	case "restore":
		f, err := parseFlags(args, map[string]func(string) bool{"restore": ValidUUID, "package": validBrowsePath, "sha256": ValidHash,
			"mode": func(s string) bool { return s == "preview" || s == "apply" }})
		if err != nil {
			return nil, err
		}
		return env.restoreRun(f["restore"], f["package"], f["sha256"], f["mode"])
	case "preview-scan":
		f, err := parseFlags(args, map[string]func(string) bool{"file": func(s string) bool { return strings.HasPrefix(s, "/") }})
		if err != nil {
			return nil, err
		}
		return env.previewScan(f["file"])
	case "list-jobs":
		if len(args) != 0 {
			return nil, Errf(CodeUsage, "list-jobs takes no arguments")
		}
		ids := []string{}
		entries, _ := os.ReadDir(env.jobsDir())
		for _, en := range entries {
			if id, ok := cutSuffix(en.Name(), ".json"); ok && ValidUUID(id) {
				ids = append(ids, id)
			}
		}
		return map[string]any{"jobs": ids}, nil
	case "":
		return nil, Errf(CodeUsage, "missing command")
	default:
		return nil, Errf(CodeUsage, "unknown command %q", cmd)
	}
}

// installJob validates a job definition that the central application
// placed into the root-owned staging area and installs it atomically.
func (e Env) installJob(file string) (any, error) {
	staging := e.stagingDir()
	clean := filepath.Clean(e.path(file))
	if filepath.Dir(clean) != staging {
		return nil, Errf(CodeUsage, "the job file must be located directly in %s", StateDir+"/staging")
	}
	st, err := os.Lstat(clean)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxJobFile {
		return nil, Errf(CodeInvalidJob, "the job file is missing, not a regular file or too large")
	}
	if e.CheckOwnership {
		if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != 0 {
			return nil, Errf(CodeInvalidJob, "the job file must be owned by root")
		}
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return nil, Errf(CodeIO, "cannot read job file: %v", err)
	}
	defer os.Remove(clean)
	var def JobDefinition
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&def); err != nil {
		return nil, Errf(CodeInvalidJob, "invalid job definition: %v", err)
	}
	if def.Format != 1 || !ValidUUID(def.JobID) || def.Revision < 1 || len(def.PlanHash) != 64 {
		return nil, Errf(CodeInvalidJob, "job definition fields are invalid")
	}
	if !ValidRecipient(def.Recipient) {
		return nil, Errf(CodeInvalidJob, "job definition has no valid transport recipient; update the central application")
	}
	if sha256Hex(def.Plan) != def.PlanHash {
		return nil, Errf(CodeInvalidJob, "plan hash does not match the plan")
	}
	target := filepath.Join(e.jobsDir(), def.JobID+".json")
	tmp, err := os.CreateTemp(e.jobsDir(), ".job-")
	if err != nil {
		return nil, Errf(CodeIO, "cannot write job: %v", err)
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(raw)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return nil, Errf(CodeIO, "cannot write job: %v", werr)
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return nil, Errf(CodeIO, "cannot set job permissions: %v", err)
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return nil, Errf(CodeIO, "cannot install job: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(e.stateJobs(), def.JobID), 0o700); err != nil {
		return nil, Errf(CodeIO, "cannot create job state: %v", err)
	}
	return map[string]any{"job_id": def.JobID, "revision": def.Revision}, nil
}
