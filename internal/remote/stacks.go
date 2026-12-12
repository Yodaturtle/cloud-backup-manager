package remote

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// PlanStack is a compose project that the job backs up completely and
// that follows changes (plan schema 5): at the start of every run the
// runner reads the project's containers and compose model and backs up
// everything that belongs to it, including volumes, bind mounts and files
// that were added after the job was saved. The administrator approved the
// whole project when saving the job; the runner never leaves the project.
//
// Not backed up: images and build contexts (only the Dockerfile of each
// build), volumes of other drivers, Docker's own socket, system areas,
// services in ExcludeServices and – with SkipCaches – services whose image
// is a cache (Redis, Memcached, …).
type PlanStack struct {
	Project         string   `json:"project"`
	ExcludeServices []string `json:"exclude_services,omitempty"`
	SkipCaches      bool     `json:"skip_caches"`
}

func (s PlanStack) validate() error {
	if !ValidProjectName(s.Project) {
		return errors.New("invalid project name")
	}
	if len(s.ExcludeServices) > 100 {
		return errors.New("too many excluded services")
	}
	for _, n := range s.ExcludeServices {
		if !ValidContainerName(n) {
			return errors.New("invalid service name")
		}
	}
	return nil
}

var cacheImagePattern = regexp.MustCompile(`(?i)(^|/)(redis|valkey|keydb|memcached|dragonfly)(:|@|$)`)

// IsCacheImage marks images whose data is a cache that does not need a
// backup (a heuristic; shared by the central application and the runner).
func IsCacheImage(image string) bool { return cacheImagePattern.MatchString(image) }

// StackPart is one path that belongs to a followed compose project.
type StackPart struct {
	Role    string `json:"role"` // compose_file, env_file, secret, config, dockerfile, volume, bind
	Path    string `json:"path"`
	Dir     bool   `json:"dir"`
	Service string `json:"service,omitempty"`
	Volume  string `json:"volume,omitempty"`
}

// skipMount reports mounts that are never backed up with a stack: Docker
// runtime files, the Docker data root itself and anything a source path
// may not be (system areas, the root directory).
func skipMount(p string) bool {
	if p == "" || p == "/" || ValidSourcePath(p) != nil {
		return true
	}
	for _, x := range []string{"/var/run", "/var/lib/docker", "/var/lib/containerd"} {
		if p == x {
			return true
		}
	}
	return strings.HasPrefix(p, "/var/run/") || strings.HasSuffix(p, "/docker.sock")
}

// StackParts lists what belongs to a compose project according to the
// containers (all states) and its compose model. info must be analyzed.
func StackParts(st PlanStack, containers []DockerContainer, info *ComposeInfo) []StackPart {
	excluded := map[string]bool{}
	for _, s := range st.ExcludeServices {
		excluded[s] = true
	}
	var out []StackPart
	seen := map[string]bool{}
	add := func(p StackPart) {
		if p.Path == "" || seen[p.Path] || skipMount(p.Path) {
			return
		}
		seen[p.Path] = true
		out = append(out, p)
	}
	if info != nil {
		for _, f := range info.ConfigFiles {
			add(StackPart{Role: "compose_file", Path: f})
		}
		for _, f := range info.EnvFiles {
			add(StackPart{Role: "env_file", Path: f})
		}
		for _, f := range info.Secrets {
			add(StackPart{Role: "secret", Path: f})
		}
		for _, f := range info.Configs {
			add(StackPart{Role: "config", Path: f})
		}
		for _, b := range info.BuildContexts {
			if !excluded[b.Service] && b.Dockerfile != "" {
				add(StackPart{Role: "dockerfile", Path: b.Dockerfile, Service: b.Service})
			}
		}
	}
	for _, c := range containers {
		if c.Project != st.Project || excluded[c.Service] || (st.SkipCaches && IsCacheImage(c.Image)) {
			continue
		}
		for _, m := range c.Mounts {
			switch {
			case m.Type == "volume" && (m.Driver == "" || m.Driver == "local"):
				add(StackPart{Role: "volume", Path: path.Clean(m.Source), Dir: true, Service: c.Service, Volume: m.Name})
			case m.Type == "bind":
				add(StackPart{Role: "bind", Path: path.Clean(m.Source), Dir: true, Service: c.Service})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// stackSourceID derives a stable source id for a path of a followed stack,
// so the same volume keeps its id across runs.
func stackSourceID(job, p string) string {
	h := sha256.Sum256([]byte("stack-source\x00" + job + "\x00" + p))
	x := hex.EncodeToString(h[:16])
	// Version nibble 8 (custom), variant 10xx.
	b := []byte(x)
	b[12] = '8'
	b[16] = "89ab"[int(b[16])%4]
	x = string(b)
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

// covers reports whether a plan source already backs up p.
func covers(sources []PlanSource, p string) bool {
	for _, s := range sources {
		if s.Path == p || (s.Recursive && (s.Path == "/" || strings.HasPrefix(p, s.Path+"/"))) {
			return true
		}
	}
	return false
}

// resolveStacks reads the followed compose projects and returns sources
// for everything that the plan's sources do not cover yet. Problems are
// warnings: the fixed sources of the job are backed up in any case.
func (b *backup) resolveStacks(ctx context.Context, sources []PlanSource) []PlanSource {
	added, events, warnings := b.env.stackSources(ctx, b.plan, sources)
	b.st.Events = append(b.st.Events, events...)
	for _, w := range warnings {
		b.warn("%s", w)
	}
	return added
}

// stackSources resolves the followed stacks of a plan (also used by the
// preview scan).
func (e Env) stackSources(ctx context.Context, plan *Plan, sources []PlanSource) ([]PlanSource, []StatusEvent, []string) {
	if len(plan.Stacks) == 0 {
		return nil, nil, nil
	}
	var warnings []string
	warn := func(f string, args ...any) { warnings = append(warnings, fmt.Sprintf(f, args...)) }
	ids, err := e.docker(ctx, time.Minute, "ps", "-a", "-q", "--no-trunc")
	if err != nil {
		warn("Docker cannot be read; new parts of followed stacks are not added: %v", err)
		return nil, nil, warnings
	}
	var list []string
	for _, id := range strings.Fields(string(ids)) {
		if containerIDPattern.MatchString(id) {
			list = append(list, id)
		}
	}
	var containers []DockerContainer
	if len(list) > 0 {
		raw, err := e.docker(ctx, 2*time.Minute, append([]string{"inspect", "--type", "container"}, list...)...)
		if err == nil {
			containers, err = ParseContainers(raw)
		}
		if err != nil {
			warn("Docker containers cannot be read; new parts of followed stacks are not added: %v", err)
			return nil, nil, warnings
		}
	}
	var added []PlanSource
	var events []StatusEvent
	all := append([]PlanSource(nil), sources...)
	for _, st := range plan.Stacks {
		info := &ComposeInfo{Project: st.Project}
		found := false
		for _, c := range containers {
			if c.Project != st.Project {
				continue
			}
			found = true
			if info.WorkingDir == "" {
				info.WorkingDir = c.WorkingDir
			}
			for _, f := range c.ConfigFiles {
				if !contains(info.ConfigFiles, f) {
					info.ConfigFiles = append(info.ConfigFiles, f)
				}
			}
		}
		if !found {
			warn("compose project %s has no containers on this server; only its saved sources are backed up", st.Project)
			continue
		}
		e.analyzeCompose(ctx, info, "")
		if info.Error != "" {
			warn("compose project %s: %s", st.Project, info.Error)
		}
		for _, part := range StackParts(st, containers, info) {
			if covers(all, part.Path) {
				continue
			}
			src := PlanSource{SourceID: stackSourceID(plan.JobID, part.Path), Type: "filesystem", Path: part.Path, Recursive: part.Dir,
				Critical: true, MissingPolicy: "warn", Excludes: []string{}}
			all = append(all, src)
			added = append(added, src)
			events = append(events, StatusEvent{Code: "stack_part_added", Name: st.Project + ": " + part.Path})
		}
	}
	return added, events, warnings
}
