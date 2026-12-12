package remote

import (
	"os"
	"os/exec"
	"strconv"
)

// SelfTestBytes is the size of the self test payload.
const SelfTestBytes = 256 << 10

// minStagingFree triggers a warning in the health report.
const minStagingFree = 1 << 30

// RunnerMain implements backup-runner. It returns the process exit code.
//
//	backup-runner version
//	backup-runner health
//	backup-runner selftest
//	backup-runner run     --job <uuid> --run <uuid> --recipient <age1…> --plan <sha256>
//	backup-runner fetch   --run <uuid> --offset <bytes>   (raw package bytes)
//	backup-runner status  --run <uuid>
//	backup-runner cancel  --run <uuid>
//	backup-runner commit  --run <uuid>
//	backup-runner cleanup --run <uuid>
func RunnerMain(args []string, env Env) int {
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	if cmd == "fetch" {
		return runnerFetch(args[1:], env)
	}
	data, err := runnerCommand(cmd, args[min(1, len(args)):], env)
	write(env.Stdout, "runner "+cmd, env.Version, env.Protocol, data, err)
	return exitCode(err)
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if he, ok := err.(*Error); ok && he.Code == CodeUsage {
		return 2
	}
	return 1
}

func runnerCommand(cmd string, args []string, env Env) (any, error) {
	switch cmd {
	case "version":
		if len(args) != 0 {
			return nil, Errf(CodeUsage, "version takes no arguments")
		}
		return env.versionInfo(), nil
	case "health", "selftest":
		if len(args) != 0 {
			return nil, Errf(CodeUsage, "%s takes no arguments", cmd)
		}
		if err := env.requireRoot(); err != nil {
			return nil, err
		}
		if cmd == "health" {
			return env.health(), nil
		}
		data, sum, err := env.writeProbe(SelfTestBytes)
		if err != nil {
			return nil, Errf(CodeIO, "staging area is not usable: %v", err)
		}
		return SelfTestInfo{Bytes: len(data), SHA256: sum, Payload: data}, nil
	case "run":
		f, err := parseFlags(args, map[string]func(string) bool{"job": ValidUUID, "run": ValidUUID,
			"recipient": ValidRecipient, "plan": ValidHash})
		if err != nil {
			return nil, err
		}
		if err := env.requireRoot(); err != nil {
			return nil, err
		}
		return env.runBackup(f["job"], f["run"], f["recipient"], f["plan"], "")
	case "run-full":
		// New full baseline: rehash everything; with
		// --transfer all every content object is sent again.
		f, err := parseFlags(args, map[string]func(string) bool{"job": ValidUUID, "run": ValidUUID,
			"recipient": ValidRecipient, "plan": ValidHash, "transfer": func(s string) bool { return s == "all" || s == "changed" }})
		if err != nil {
			return nil, err
		}
		if err := env.requireRoot(); err != nil {
			return nil, err
		}
		return env.runBackup(f["job"], f["run"], f["recipient"], f["plan"], f["transfer"])
	case "status", "cancel", "commit", "cleanup":
		f, err := parseFlags(args, map[string]func(string) bool{"run": ValidUUID})
		if err != nil {
			return nil, err
		}
		if err := env.requireRoot(); err != nil {
			return nil, err
		}
		switch cmd {
		case "status":
			return env.runStatus(f["run"])
		case "cancel":
			return env.runCancel(f["run"])
		case "commit":
			return env.runCommit(f["run"])
		default:
			return env.runCleanup(f["run"])
		}
	case "":
		return nil, Errf(CodeUsage, "missing command")
	default:
		return nil, Errf(CodeUsage, "unknown command %q", cmd)
	}
}

func (e Env) jobExists(id string) bool {
	return e.fileCheck("job", ConfigDir+"/jobs/"+id+".json", false, 0o600).Status == "ok"
}

func (e Env) health() HealthInfo {
	checks := e.installationChecks()
	free := freeBytes(e.stagingDir())
	if _, _, err := e.writeProbe(4096); err != nil {
		checks = append(checks, HealthCheck{ID: "staging_write", Status: "error", Detail: err.Error()})
	} else {
		checks = append(checks, HealthCheck{ID: "staging_write", Status: "ok"})
	}
	space := HealthCheck{ID: "staging_space", Status: "ok", Detail: strconv.FormatUint(free>>20, 10) + " MiB"}
	if free < minStagingFree {
		space.Status = "warning"
	}
	checks = append(checks, space)
	_, dockerErr := exec.LookPath("docker")
	return HealthInfo{Status: worst(checks), Checks: checks, JobCount: e.jobCount(), StagingFreeBytes: free,
		DockerAvailable: dockerErr == nil}
}

// runnerFetch streams raw package bytes on stdout. Errors are reported as
// JSON on stderr with a non-zero exit code.
func runnerFetch(args []string, env Env) int {
	var err error
	f, err := parseFlags(args, map[string]func(string) bool{"run": ValidUUID, "offset": validOffset})
	if err == nil {
		err = env.requireRoot()
	}
	if err == nil {
		signalIgnoreHangup()
		off, _ := strconv.ParseInt(f["offset"], 10, 64)
		err = env.runFetch(f["run"], off, env.Stdout)
	}
	if err != nil {
		stderr := env.Stderr
		if stderr == nil {
			stderr = os.Stderr
		}
		write(stderr, "runner fetch", env.Version, env.Protocol, nil, err)
		return exitCode(err)
	}
	return 0
}
