package engine

import (
	"context"
	"encoding/json"
	"path"
	"sort"
	"strings"

	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/remote"
)

// PointStack is a compose project contained in a restore point.
type PointStack struct {
	Project    string      `json:"project"`
	WorkingDir string      `json:"working_dir"`
	Parts      []StackItem `json:"parts"`
	// ComposeFiles in the order compose uses them.
	ComposeFiles []string `json:"compose_files"`
	// Followed: backed up completely ("follow stack"), parts found at run
	// time; otherwise the parts are sources of the job.
	Followed bool `json:"followed"`
}

// StackItem is a path of a stack in a restore point.
type StackItem struct {
	Role    string `json:"role"` // compose_file, env_file, secret, config, dockerfile, volume, bind, other
	Path    string `json:"path"`
	Volume  string `json:"volume,omitempty"`
	Service string `json:"service,omitempty"`
}

// PointStacks lists the compose projects of a restore point with the paths
// that the restore point holds for each. Sources discovered from Docker
// carry their project; parts of followed stacks come from the run that
// created the restore point and from the latest Docker scan of the server.
func (e *Engine) PointStacks(ctx context.Context, rpID string) ([]PointStack, error) {
	rp, err := e.store.GetRestorePoint(ctx, rpID)
	if err != nil || rp.Status == "deleted" {
		return nil, ErrNotFound
	}
	j, err := e.jobs.Get(ctx, rp.JobID)
	if err != nil {
		return nil, err
	}
	db, err := e.repo.OpenManifest(rp.JobID, rp.ID)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	inPoint := func(p string) bool {
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM entries WHERE path = ? OR (path > ? AND path < ?) LIMIT 1`,
			p, p+"/", p+"0").Scan(&one)
		return err == nil
	}
	byProject := map[string]*PointStack{}
	seen := map[string]bool{}
	add := func(project string, followed bool, it StackItem) {
		if project == "" || !remote.ValidProjectName(project) || it.Path == "" || seen[project+"\x00"+it.Path] || !inPoint(it.Path) {
			return
		}
		seen[project+"\x00"+it.Path] = true
		st := byProject[project]
		if st == nil {
			st = &PointStack{Project: project, Parts: []StackItem{}, ComposeFiles: []string{}}
			byProject[project] = st
		}
		st.Followed = st.Followed || followed
		if it.Role == "compose_file" {
			if st.WorkingDir == "" {
				st.WorkingDir = path.Dir(it.Path)
			}
			st.ComposeFiles = append(st.ComposeFiles, it.Path)
		}
		st.Parts = append(st.Parts, it)
	}
	for _, s := range j.Sources {
		if s.Origin == nil || s.Origin.Project == "" {
			continue
		}
		role := s.Origin.Role
		if role == "" || role == "build" || role == "profile" {
			role = "other"
		}
		add(s.Origin.Project, false, StackItem{Role: role, Path: s.Path, Volume: s.Origin.Volume, Service: s.Origin.Service})
	}
	if len(j.FollowStacks) > 0 {
		e.followedParts(ctx, j, rp, add)
	}
	for _, f := range j.FollowStacks {
		if st := byProject[f.Project]; st != nil {
			st.Followed = true
		}
	}
	out := make([]PointStack, 0, len(byProject))
	for _, st := range byProject {
		sort.Slice(st.Parts, func(a, b int) bool {
			if st.Parts[a].Role != st.Parts[b].Role {
				return roleOrder(st.Parts[a].Role) < roleOrder(st.Parts[b].Role)
			}
			return st.Parts[a].Path < st.Parts[b].Path
		})
		out = append(out, *st)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Project < out[b].Project })
	return out, nil
}

func roleOrder(r string) int {
	for i, x := range []string{"compose_file", "env_file", "secret", "config", "dockerfile", "volume", "bind", "other"} {
		if x == r {
			return i
		}
	}
	return 99
}

// followedParts adds the parts of followed stacks: paths the run added
// ("stack_part_added" events) and what the latest Docker scan lists.
func (e *Engine) followedParts(ctx context.Context, j *jobs.Job, rp *RestorePoint, add func(string, bool, StackItem)) {
	followed := map[string]remote.PlanStack{}
	for _, st := range j.FollowStacks {
		followed[st.Project] = st
	}
	if e.docker != nil {
		if scan, _, err := e.docker.Get(ctx, j.ServerID); err == nil && scan != nil {
			for _, st := range j.FollowStacks {
				for _, c := range scan.Containers {
					if c.Project != st.Project {
						continue
					}
					for _, f := range c.ConfigFiles {
						add(st.Project, true, StackItem{Role: "compose_file", Path: path.Clean(f)})
					}
				}
				for _, part := range remote.StackParts(st, scan.Containers, nil) {
					add(st.Project, true, StackItem{Role: part.Role, Path: part.Path, Volume: part.Volume, Service: part.Service})
				}
			}
		}
	}
	if rp.RunID == "" {
		return
	}
	rows, err := e.store.db.QueryContext(ctx, `SELECT params_json FROM run_events WHERE run_id = ? AND code = 'stack_part_added'`, rp.RunID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		name := paramString(raw, "name")
		project, p, ok := strings.Cut(name, ": ")
		if !ok {
			continue
		}
		if _, isFollowed := followed[project]; isFollowed && strings.HasPrefix(p, "/") {
			add(project, true, StackItem{Role: "other", Path: path.Clean(p)})
		}
	}
}

// StackSelection resolves selected projects of a restore point to their
// paths, compose files and named volumes.
func (e *Engine) StackSelection(ctx context.Context, rpID string, projects []string) ([]PointStack, error) {
	all, err := e.PointStacks(ctx, rpID)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, p := range projects {
		want[p] = true
	}
	var out []PointStack
	for _, st := range all {
		if want[st.Project] {
			out = append(out, st)
			delete(want, st.Project)
		}
	}
	if len(want) > 0 || len(out) == 0 {
		return nil, jobs.FieldErrors{"stacks": "unknown compose project"}
	}
	return out, nil
}

func paramString(raw, key string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
