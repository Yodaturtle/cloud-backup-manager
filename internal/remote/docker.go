package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Error codes of the Docker integration.
const (
	CodeDockerUnavailable = "DOCKER_UNAVAILABLE"
	CodeDockerFailed      = "DOCKER_COMMAND_FAILED"
	CodeHookFailed        = "HOOK_FAILED"
	CodeContainerStop     = "CONTAINER_STOP_FAILED"
)

// DockerScan is the result of backup-admin docker-scan.
// It never contains environment values or secret contents.
type DockerScan struct {
	Available  bool              `json:"available"`
	Version    string            `json:"version"`
	Error      string            `json:"error,omitempty"`
	Containers []DockerContainer `json:"containers"`
	Volumes    []DockerVolume    `json:"volumes"`
	Projects   []ComposeInfo     `json:"projects"`
	Warnings   []string          `json:"warnings"`
	ScannedAt  time.Time         `json:"scanned_at"`
}

// DockerContainer describes one container (running or stopped).
type DockerContainer struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Image         string            `json:"image"`
	ImageID       string            `json:"image_id"`
	State         string            `json:"state"`
	Project       string            `json:"project,omitempty"`
	Service       string            `json:"service,omitempty"`
	WorkingDir    string            `json:"working_dir,omitempty"`
	ConfigFiles   []string          `json:"config_files,omitempty"`
	RestartPolicy string            `json:"restart_policy,omitempty"`
	Mounts        []DockerMount     `json:"mounts"`
	Labels        map[string]string `json:"labels,omitempty"`
}

// DockerMount is a mount of a container.
type DockerMount struct {
	Type        string `json:"type"` // bind, volume, tmpfs
	Name        string `json:"name,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Driver      string `json:"driver,omitempty"`
	RW          bool   `json:"rw"`
}

// DockerVolume is a Docker volume.
type DockerVolume struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver"`
	Mountpoint string            `json:"mountpoint"`
	Labels     map[string]string `json:"labels,omitempty"`
	Anonymous  bool              `json:"anonymous"`
	UsedBy     []string          `json:"used_by"`
}

// ComposeInfo holds the files of a compose project.
type ComposeInfo struct {
	Project       string         `json:"project"`
	WorkingDir    string         `json:"working_dir"`
	ConfigFiles   []string       `json:"config_files"`
	EnvFiles      []string       `json:"env_files"`
	Secrets       []string       `json:"secrets"`
	Configs       []string       `json:"configs"`
	BuildContexts []ComposeBuild `json:"build_contexts"`
	ProfilePaths  []ProfilePath  `json:"profile_paths"`
	Error         string         `json:"error,omitempty"`
}

// ComposeBuild is the build context of a service. Dockerfile is the
// build file inside it (empty if it does not exist as a file, e.g. an
// inline Dockerfile); only the Dockerfile is backed up, never the build
// context with sources or binaries.
type ComposeBuild struct {
	Service    string `json:"service"`
	Context    string `json:"context"`
	Dockerfile string `json:"dockerfile,omitempty"`
}

// ProfilePath is a directory of an optional per-project layout that belongs
// to a project, e.g. <root>/configs/<project>.
type ProfilePath struct {
	Role string `json:"role"`
	Path string `json:"path"`
}

// Consistency describes how a job keeps data consistent.
type Consistency struct {
	// Mode: live, hook, stop_containers, stop_compose (single stack, plan
	// schema 2) or stacks (one rule per stack plus an optional command
	// before/after, plan schema 3).
	Mode           string      `json:"mode"`
	Containers     []string    `json:"containers,omitempty"`
	Project        string      `json:"project,omitempty"`
	Stacks         []StackRule `json:"stacks,omitempty"`
	PreCommand     string      `json:"pre_command,omitempty"`
	PostCommand    string      `json:"post_command,omitempty"`
	HookTimeoutSec int         `json:"hook_timeout_sec,omitempty"`
	Sensitive      bool        `json:"sensitive,omitempty"`
}

// StackRule is the consistency behavior of one compose project (or, with
// an empty project, of standalone containers).
type StackRule struct {
	Project    string   `json:"project"`
	Mode       string   `json:"mode"` // live, stop_compose, stop_containers
	Containers []string `json:"containers,omitempty"`
}

var (
	containerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	projectPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	containerIDPattern   = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	anonymousVolume      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidContainerName accepts Docker container names.
func ValidContainerName(s string) bool { return containerNamePattern.MatchString(s) }

// ValidProjectName accepts Docker Compose project names.
func ValidProjectName(s string) bool { return projectPattern.MatchString(s) }

// Validate checks the consistency settings.
func (c *Consistency) Validate() error {
	validHook := func(required bool) error {
		if strings.TrimSpace(c.PreCommand) == "" && strings.TrimSpace(c.PostCommand) == "" {
			if required {
				return errors.New("the pre command is required")
			}
			return nil
		}
		if required && strings.TrimSpace(c.PreCommand) == "" {
			return errors.New("the pre command is required")
		}
		for _, cmd := range []string{c.PreCommand, c.PostCommand} {
			if len(cmd) > 8192 || strings.ContainsRune(cmd, 0) {
				return errors.New("command too long or invalid")
			}
		}
		if c.HookTimeoutSec < 1 || c.HookTimeoutSec > 24*3600 {
			return errors.New("hook timeout must be between 1 s and 24 h")
		}
		return nil
	}
	switch c.Mode {
	case "live":
		return nil
	case "hook":
		return validHook(true)
	case "stacks":
		if len(c.Stacks) > 100 {
			return errors.New("too many stack rules")
		}
		seen := map[string]bool{}
		for _, r := range c.Stacks {
			if seen[r.Project] {
				return fmt.Errorf("duplicate rule for stack %q", r.Project)
			}
			seen[r.Project] = true
			if r.Project != "" && !ValidProjectName(r.Project) {
				return fmt.Errorf("invalid compose project name %q", r.Project)
			}
			switch r.Mode {
			case "live":
			case "stop_compose":
				if r.Project == "" {
					return errors.New("stopping a stack needs a project name")
				}
			case "stop_containers":
				if len(r.Containers) == 0 || len(r.Containers) > 100 {
					return errors.New("select between 1 and 100 containers")
				}
				for _, n := range r.Containers {
					if !ValidContainerName(n) {
						return fmt.Errorf("invalid container name %q", n)
					}
				}
			default:
				return fmt.Errorf("invalid mode for stack %q", r.Project)
			}
		}
		return validHook(false)
	case "stop_containers":
		if len(c.Containers) == 0 || len(c.Containers) > 100 {
			return errors.New("select between 1 and 100 containers")
		}
		for _, n := range c.Containers {
			if !ValidContainerName(n) {
				return fmt.Errorf("invalid container name %q", n)
			}
		}
	case "stop_compose":
		if !ValidProjectName(c.Project) {
			return errors.New("invalid compose project name")
		}
	default:
		return errors.New("invalid consistency mode")
	}
	return nil
}

// dockerBin returns the Docker CLI path (tests use a fake binary).
func (e Env) dockerBin() (string, error) {
	if e.DockerBin != "" {
		return e.DockerBin, nil
	}
	return exec.LookPath("docker")
}

// docker runs the Docker CLI with fixed arguments; nothing passes a shell.
func (e Env) docker(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	bin, err := e.dockerBin()
	if err != nil {
		return nil, Errf(CodeDockerUnavailable, "docker is not installed")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &limitWriter{w: &errb, n: 4096}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.Bytes(), Errf(CodeDockerFailed, "docker %s: %s", args[0], msg)
	}
	return out.Bytes(), nil
}

type limitWriter struct {
	w *bytes.Buffer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}

// inspectContainer is the subset of `docker inspect` that is decoded. The
// environment (Config.Env) is deliberately not part of it.
type inspectContainer struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	Image string `json:"Image"`
	State struct {
		Status string `json:"Status"`
	} `json:"State"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		Driver      string `json:"Driver"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

type inspectVolume struct {
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Mountpoint string            `json:"Mountpoint"`
	Labels     map[string]string `json:"Labels"`
}

// ParseContainers converts `docker inspect` output of containers.
func ParseContainers(raw []byte) ([]DockerContainer, error) {
	var list []inspectContainer
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	out := make([]DockerContainer, 0, len(list))
	for _, c := range list {
		l := c.Config.Labels
		dc := DockerContainer{ID: c.ID, Name: strings.TrimPrefix(c.Name, "/"), Image: c.Config.Image, ImageID: c.Image,
			State: c.State.Status, Project: l["com.docker.compose.project"], Service: l["com.docker.compose.service"],
			WorkingDir: l["com.docker.compose.project.working_dir"], RestartPolicy: c.HostConfig.RestartPolicy.Name,
			Mounts: []DockerMount{}, Labels: map[string]string{}}
		for k, v := range l {
			if strings.HasPrefix(k, "com.docker.compose.") {
				dc.Labels[k] = v
			}
		}
		if files := l["com.docker.compose.project.config_files"]; files != "" {
			for _, f := range strings.Split(files, ",") {
				if f = strings.TrimSpace(f); f != "" {
					if !strings.HasPrefix(f, "/") && dc.WorkingDir != "" {
						f = path.Join(dc.WorkingDir, f)
					}
					dc.ConfigFiles = append(dc.ConfigFiles, path.Clean(f))
				}
			}
		}
		for _, m := range c.Mounts {
			dc.Mounts = append(dc.Mounts, DockerMount{Type: m.Type, Name: m.Name, Source: m.Source, Destination: m.Destination,
				Driver: m.Driver, RW: m.RW})
		}
		out = append(out, dc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ParseVolumes converts `docker volume inspect` output.
func ParseVolumes(raw []byte, containers []DockerContainer) ([]DockerVolume, error) {
	var list []inspectVolume
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	used := map[string][]string{}
	for _, c := range containers {
		for _, m := range c.Mounts {
			if m.Type == "volume" && m.Name != "" {
				used[m.Name] = append(used[m.Name], c.Name)
			}
		}
	}
	out := make([]DockerVolume, 0, len(list))
	for _, v := range list {
		u := used[v.Name]
		if u == nil {
			u = []string{}
		}
		out = append(out, DockerVolume{Name: v.Name, Driver: v.Driver, Mountpoint: v.Mountpoint, Labels: v.Labels,
			Anonymous: anonymousVolume.MatchString(v.Name), UsedBy: u})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// composeConfig is the subset of `docker compose config --format json`.
// Environment values are not decoded.
type composeConfig struct {
	Services map[string]struct {
		Build   json.RawMessage `json:"build"`
		EnvFile json.RawMessage `json:"env_file"`
	} `json:"services"`
	Secrets map[string]struct {
		File string `json:"file"`
	} `json:"secrets"`
	Configs map[string]struct {
		File string `json:"file"`
	} `json:"configs"`
}

// ParseComposeConfig extracts file paths from a resolved compose model.
func ParseComposeConfig(raw []byte, info *ComposeInfo) error {
	var cfg composeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	abs := func(p string) string {
		if p == "" {
			return ""
		}
		if !strings.HasPrefix(p, "/") {
			p = path.Join(info.WorkingDir, p)
		}
		return path.Clean(p)
	}
	env := map[string]bool{}
	for _, f := range info.EnvFiles {
		env[f] = true
	}
	names := make([]string, 0, len(cfg.Services))
	for n := range cfg.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		svc := cfg.Services[name]
		// env_file: list of strings (older) or list of {path, required}.
		var asStrings []string
		var asObjects []struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(svc.EnvFile, &asStrings) == nil {
			for _, p := range asStrings {
				env[abs(p)] = true
			}
		} else if json.Unmarshal(svc.EnvFile, &asObjects) == nil {
			for _, o := range asObjects {
				env[abs(o.Path)] = true
			}
		}
		var build struct {
			Context    string `json:"context"`
			Dockerfile string `json:"dockerfile"`
			Inline     string `json:"dockerfile_inline"`
		}
		var buildString string
		if json.Unmarshal(svc.Build, &build) == nil && build.Context != "" {
			b := ComposeBuild{Service: name, Context: abs(build.Context)}
			if build.Inline == "" {
				b.Dockerfile = dockerfilePath(b.Context, build.Dockerfile)
			}
			info.BuildContexts = append(info.BuildContexts, b)
		} else if json.Unmarshal(svc.Build, &buildString) == nil && buildString != "" {
			b := ComposeBuild{Service: name, Context: abs(buildString)}
			b.Dockerfile = dockerfilePath(b.Context, "")
			info.BuildContexts = append(info.BuildContexts, b)
		}
	}
	delete(env, "")
	info.EnvFiles = sortedKeys(env)
	for _, s := range cfg.Secrets {
		if s.File != "" {
			info.Secrets = append(info.Secrets, abs(s.File))
		}
	}
	for _, c := range cfg.Configs {
		if c.File != "" {
			info.Configs = append(info.Configs, abs(c.File))
		}
	}
	sort.Strings(info.Secrets)
	sort.Strings(info.Configs)
	return nil
}

// dockerfilePath resolves the build file of a context ("Dockerfile" by
// default; relative paths are relative to the context). Existence is
// checked on the server by checkDockerfiles.
func dockerfilePath(context, file string) string {
	if file == "" {
		file = "Dockerfile"
	}
	if !strings.HasPrefix(file, "/") {
		file = path.Join(context, file)
	}
	return path.Clean(file)
}

// checkDockerfiles clears Dockerfile paths that are not regular files.
func (e Env) checkDockerfiles(info *ComposeInfo) {
	for i := range info.BuildContexts {
		f := info.BuildContexts[i].Dockerfile
		if f == "" {
			continue
		}
		if st, err := os.Stat(f); err != nil || !st.Mode().IsRegular() || ValidSourcePath(f) != nil {
			info.BuildContexts[i].Dockerfile = ""
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// analyzeCompose resolves a compose project with `docker compose config`.
func (e Env) analyzeCompose(ctx context.Context, info *ComposeInfo, profileRoot string) {
	info.EnvFiles, info.Secrets, info.Configs, info.BuildContexts, info.ProfilePaths = []string{}, []string{}, []string{}, []ComposeBuild{}, []ProfilePath{}
	if info.WorkingDir != "" {
		if st, err := os.Stat(filepath.Join(info.WorkingDir, ".env")); err == nil && st.Mode().IsRegular() {
			info.EnvFiles = append(info.EnvFiles, path.Join(info.WorkingDir, ".env"))
		}
	}
	if len(info.ConfigFiles) > 0 {
		args := []string{"compose"}
		if info.Project != "" {
			args = append(args, "-p", info.Project)
		}
		if info.WorkingDir != "" {
			args = append(args, "--project-directory", info.WorkingDir)
		}
		for _, f := range info.ConfigFiles {
			args = append(args, "-f", f)
		}
		args = append(args, "config", "--format", "json")
		if out, err := e.docker(ctx, time.Minute, args...); err != nil {
			info.Error = err.Error()
		} else if err := ParseComposeConfig(out, info); err != nil {
			info.Error = "compose model cannot be read: " + err.Error()
		} else {
			e.checkDockerfiles(info)
		}
	}
	if profileRoot != "" && info.Project != "" {
		for _, role := range []string{"configs", "secrets", "build", "apps"} {
			p := path.Join(profileRoot, role, info.Project)
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				info.ProfilePaths = append(info.ProfilePaths, ProfilePath{Role: role, Path: p})
			}
		}
	}
}

// dockerScan implements backup-admin docker-scan.
func (e Env) dockerScan(profileRoot string) (any, error) {
	ctx := context.Background()
	scan := &DockerScan{Containers: []DockerContainer{}, Volumes: []DockerVolume{}, Projects: []ComposeInfo{}, Warnings: []string{},
		ScannedAt: time.Now().UTC()}
	out, err := e.docker(ctx, 30*time.Second, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		scan.Error = err.Error()
		return scan, nil
	}
	scan.Available, scan.Version = true, strings.TrimSpace(string(out))
	ids, err := e.docker(ctx, time.Minute, "ps", "-a", "-q", "--no-trunc")
	if err != nil {
		return nil, err
	}
	idList := strings.Fields(string(ids))
	for _, id := range idList {
		if !containerIDPattern.MatchString(id) {
			return nil, Errf(CodeDockerFailed, "unexpected container id")
		}
	}
	if len(idList) > 0 {
		raw, err := e.docker(ctx, 2*time.Minute, append([]string{"inspect", "--type", "container"}, idList...)...)
		if err != nil {
			return nil, err
		}
		if scan.Containers, err = ParseContainers(raw); err != nil {
			return nil, Errf(CodeDockerFailed, "container information cannot be read: %v", err)
		}
	}
	names, err := e.docker(ctx, time.Minute, "volume", "ls", "-q")
	if err != nil {
		return nil, err
	}
	if vols := strings.Fields(string(names)); len(vols) > 0 {
		raw, err := e.docker(ctx, 2*time.Minute, append([]string{"volume", "inspect"}, vols...)...)
		if err != nil {
			return nil, err
		}
		if scan.Volumes, err = ParseVolumes(raw, scan.Containers); err != nil {
			return nil, Errf(CodeDockerFailed, "volume information cannot be read: %v", err)
		}
	}
	projects := map[string]*ComposeInfo{}
	for _, c := range scan.Containers {
		if c.Project == "" {
			continue
		}
		p := projects[c.Project]
		if p == nil {
			p = &ComposeInfo{Project: c.Project, WorkingDir: c.WorkingDir}
			projects[c.Project] = p
		}
		for _, f := range c.ConfigFiles {
			if !contains(p.ConfigFiles, f) {
				p.ConfigFiles = append(p.ConfigFiles, f)
			}
		}
	}
	for _, name := range sortedProjectNames(projects) {
		p := projects[name]
		e.analyzeCompose(ctx, p, profileRoot)
		if p.Error != "" {
			scan.Warnings = append(scan.Warnings, "compose project "+name+": "+p.Error)
		}
		scan.Projects = append(scan.Projects, *p)
	}
	return scan, nil
}

// composeAnalyze implements backup-admin compose-analyze --file.
func (e Env) composeAnalyze(file, profileRoot string) (any, error) {
	st, err := os.Stat(file)
	if err != nil || !st.Mode().IsRegular() {
		return nil, Errf(CodeSourceMissing, "%s is not a readable file", file)
	}
	dir := path.Dir(file)
	info := &ComposeInfo{Project: strings.ToLower(regexp.MustCompile(`[^a-zA-Z0-9_-]`).ReplaceAllString(path.Base(dir), "")),
		WorkingDir: dir, ConfigFiles: []string{file}}
	if !ValidProjectName(info.Project) {
		info.Project = ""
	}
	e.analyzeCompose(context.Background(), info, profileRoot)
	return info, nil
}

func sortedProjectNames(m map[string]*ComposeInfo) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// stoppedFile records containers stopped by a run for crash recovery.
const stoppedFile = "stopped-containers.json"

// prepareConsistency runs the pre phase of the consistency mode and
// returns a finally function that must always be called.
func (b *backup) prepareConsistency(ctx context.Context) (func(), error) {
	c := b.plan.Consistency
	if c == nil || c.Mode == "live" {
		return func() {}, nil
	}
	// Normalize the legacy single-stack modes into rules.
	var rules []StackRule
	switch c.Mode {
	case "stop_containers":
		rules = []StackRule{{Mode: "stop_containers", Containers: c.Containers}}
	case "stop_compose":
		rules = []StackRule{{Project: c.Project, Mode: "stop_compose"}}
	case "stacks":
		rules = c.Stacks
	}
	// Order: command before → stop containers → [read data] → start
	// containers → command after. The returned function undoes what was
	// done so far in every case.
	postHook := func() {}
	if strings.TrimSpace(c.PreCommand) != "" || strings.TrimSpace(c.PostCommand) != "" {
		postHook = func() {
			if strings.TrimSpace(c.PostCommand) == "" {
				return
			}
			if code, err := runHook(c.PostCommand, c.HookTimeoutSec); err != nil {
				b.warn("post command failed (exit code %d)", code)
			} else {
				b.st.Events = append(b.st.Events, StatusEvent{Code: "post_hook_ok"})
			}
		}
		if strings.TrimSpace(c.PreCommand) != "" {
			code, err := runHook(c.PreCommand, c.HookTimeoutSec)
			if err != nil {
				return postHook, Errf(CodeHookFailed, "pre command failed (exit code %d)", code)
			}
			b.st.Events = append(b.st.Events, StatusEvent{Code: "pre_hook_ok"})
		}
	}
	finally, err := b.stopContainers(ctx, rules)
	return func() { finally(); postHook() }, err
}

// stopContainers stops the containers selected by the rules (each
// container once) and returns the function that starts them again.
func (b *backup) stopContainers(ctx context.Context, rules []StackRule) (func(), error) {
	e := b.env
	var ids []string
	seen := map[string]bool{}
	add := func(out []byte) {
		for _, id := range strings.Fields(string(out)) {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	for _, r := range rules {
		switch r.Mode {
		case "stop_containers":
			for _, name := range r.Containers {
				out, err := e.docker(ctx, time.Minute, "ps", "-q", "--no-trunc", "--filter", "name=^/"+name+"$")
				if err != nil {
					return func() {}, err
				}
				add(out)
			}
		case "stop_compose":
			out, err := e.docker(ctx, time.Minute, "ps", "-q", "--no-trunc", "--filter", "label=com.docker.compose.project="+r.Project)
			if err != nil {
				return func() {}, err
			}
			add(out)
		}
	}
	if len(ids) == 0 {
		return func() {}, nil
	}
	{
		for _, id := range ids {
			if !containerIDPattern.MatchString(id) {
				return func() {}, Errf(CodeDockerFailed, "unexpected container id")
			}
		}
		// Record before stopping so a crash cannot leave them stopped.
		raw, _ := json.Marshal(ids)
		if err := os.WriteFile(filepath.Join(b.dir, stoppedFile), raw, 0o600); err != nil {
			return func() {}, err
		}
		var stopped []string
		finally := func() {
			for _, id := range stopped {
				if _, err := e.docker(context.Background(), 2*time.Minute, "start", id); err != nil {
					b.warn("container %s could not be restarted: %v", id[:12], err)
				}
			}
			if len(stopped) > 0 {
				b.st.StartedContainers = len(stopped)
			}
			os.Remove(filepath.Join(b.dir, stoppedFile))
		}
		for _, id := range ids {
			if _, err := e.docker(ctx, 5*time.Minute, "stop", "--time", "120", id); err != nil {
				return finally, Errf(CodeContainerStop, "container %s could not be stopped: %v", id[:12], err)
			}
			stopped = append(stopped, id)
			b.st.StoppedContainers = len(stopped)
		}
		return finally, nil
	}
}

// runHook executes an administrator-defined command from the root-owned
// plan. Its output is discarded because it may contain secrets.
func runHook(command string, timeoutSec int) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Dir = "/"
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), err
	}
	return -1, err
}

// recoverContainers restarts containers left stopped by a crashed run of
// the job. Called with the job lock held.
func (e Env) recoverContainers(job string, warn func(string)) {
	base := filepath.Join(e.jobState(job), "pending")
	entries, _ := os.ReadDir(base)
	for _, en := range entries {
		f := filepath.Join(base, en.Name(), stoppedFile)
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var ids []string
		json.Unmarshal(raw, &ids)
		for _, id := range ids {
			if containerIDPattern.MatchString(id) {
				if _, err := e.docker(context.Background(), 2*time.Minute, "start", id); err != nil {
					warn("container " + id[:12] + " from an interrupted run could not be restarted")
				}
			}
		}
		os.Remove(f)
		warn(fmt.Sprintf("restarted %d container(s) left stopped by an interrupted run", len(ids)))
	}
}
