// Package docker stores Docker discovery results per server and detects
// drift between jobs and the current Docker configuration.
package docker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/remote"
)

// CacheTTL is how long a scan is considered current.
const CacheTTL = 15 * time.Minute

// ErrNoScan means the server was never scanned.
var ErrNoScan = errors.New("no docker scan available")

// Store keeps the latest scan per server.
type Store struct{ db *sql.DB }

// NewStore creates a store.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// Save replaces the scan of a server.
func (s *Store) Save(ctx context.Context, serverID string, scan *remote.DockerScan) error {
	raw, err := json.Marshal(scan)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO docker_scans (server_id, scanned_at, scan_json) VALUES (?, ?, ?)
		ON CONFLICT(server_id) DO UPDATE SET scanned_at = excluded.scanned_at, scan_json = excluded.scan_json`,
		serverID, dbtime.Now(), string(raw))
	return err
}

// Get returns the latest scan of a server.
func (s *Store) Get(ctx context.Context, serverID string) (*remote.DockerScan, time.Time, error) {
	var at, raw string
	err := s.db.QueryRowContext(ctx, `SELECT scanned_at, scan_json FROM docker_scans WHERE server_id = ?`, serverID).Scan(&at, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, ErrNoScan
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	var scan remote.DockerScan
	if err := json.Unmarshal([]byte(raw), &scan); err != nil {
		return nil, time.Time{}, err
	}
	return &scan, dbtime.Parse(at), nil
}

var (
	databaseImage = regexp.MustCompile(`(?i)(^|/)(mariadb|mysql|postgres|postgis|mongo|mongodb|timescaledb|influxdb|couchdb|cassandra|clickhouse)(:|@|$)`)
	cacheImage    = regexp.MustCompile(`(?i)(^|/)(redis|valkey|keydb|memcached|dragonfly)(:|@|$)`)
)

// IsDatabaseImage marks images whose files are not consistent while the
// container runs.
func IsDatabaseImage(image string) bool { return databaseImage.MatchString(image) }

// IsCacheImage marks images with likely cache data. Whole-stack
// selections leave such services out (also for followed stacks).
func IsCacheImage(image string) bool { return remote.IsCacheImage(image) }

// Drift is one difference between a job's Docker sources and the latest
// scan. The job's sources are never changed automatically; for followed
// stacks the runner backs up new parts on its own, so such differences are
// informational (Info) and neither warn nor notify.
type Drift struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Path   string `json:"path,omitempty"`
	Info   bool   `json:"info,omitempty"`
}

// Warnings returns the drift entries that need attention.
func Warnings(d []Drift) []Drift {
	var out []Drift
	for _, x := range d {
		if !x.Info {
			out = append(out, x)
		}
	}
	return out
}

// DetectDrift compares Docker-derived sources of a job with a scan.
func DetectDrift(j *jobs.Job, scan *remote.DockerScan) []Drift {
	if scan == nil || !scan.Available {
		return nil
	}
	byService := map[string]remote.DockerContainer{}
	byName := map[string]remote.DockerContainer{}
	for _, c := range scan.Containers {
		if c.Project != "" && c.Service != "" {
			byService[c.Project+"/"+c.Service] = c
		}
		byName[c.Name] = c
	}
	volumes := map[string]bool{}
	for _, v := range scan.Volumes {
		volumes[v.Name] = true
	}
	projects := map[string]remote.ComposeInfo{}
	for _, p := range scan.Projects {
		projects[p.Project] = p
	}
	covered := func(p string) bool {
		for _, s := range j.Sources {
			if s.Path == p || (s.Recursive && strings.HasPrefix(p, strings.TrimSuffix(s.Path, "/")+"/")) {
				return true
			}
		}
		return false
	}
	followed := map[string]remote.PlanStack{}
	for _, st := range j.FollowStacks {
		followed[st.Project] = st
	}
	var out []Drift
	seen := map[string]bool{}
	add := func(d Drift) {
		key := d.Code + "|" + d.Detail + "|" + d.Path
		if !seen[key] {
			seen[key] = true
			out = append(out, d)
		}
	}
	selected := map[string]remote.DockerContainer{}
	for _, s := range j.Sources {
		o := s.Origin
		if o == nil || o.Kind != "docker" {
			continue
		}
		_, follow := followed[o.Project]
		switch {
		case o.Project != "" && o.Service != "":
			c, ok := byService[o.Project+"/"+o.Service]
			if !ok {
				// A followed stack may drop services; its saved sources
				// are then only missing with a warning in the run.
				add(Drift{Code: "service_missing", Detail: o.Project + "/" + o.Service, Info: follow})
				continue
			}
			selected[c.ID] = c
		case o.Container != "":
			c, ok := byName[o.Container]
			if !ok {
				add(Drift{Code: "container_missing", Detail: o.Container})
				continue
			}
			selected[c.ID] = c
		}
		if o.Project != "" {
			if _, ok := projects[o.Project]; !ok && o.Service == "" {
				add(Drift{Code: "project_missing", Detail: o.Project})
			}
		}
		if o.Role == "volume" && o.Volume != "" && !volumes[o.Volume] {
			add(Drift{Code: "volume_missing", Detail: o.Volume, Path: s.Path, Info: follow})
		}
		if o.Role == "compose_file" && o.Project != "" {
			if p, ok := projects[o.Project]; ok {
				found := false
				for _, f := range p.ConfigFiles {
					if f == s.Path {
						found = true
					}
				}
				if !found {
					add(Drift{Code: "compose_file_changed", Detail: o.Project, Path: s.Path, Info: follow})
				}
			}
		}
	}
	// New mounts of selected services/containers that no source covers.
	for _, c := range selected {
		if st, ok := followed[c.Project]; ok && c.Project != "" && !contains(st.ExcludeServices, c.Service) && !IsCacheImage(c.Image) {
			continue // reported below as part of the followed stack
		}
		for _, m := range c.Mounts {
			if m.Type != "bind" && m.Type != "volume" {
				continue
			}
			if m.Source == "" || remote.ValidSourcePath(m.Source) != nil || strings.HasPrefix(m.Source, "/var/run/") {
				continue
			}
			if !covered(m.Source) {
				add(Drift{Code: "mount_added", Detail: c.Name + ":" + m.Destination, Path: m.Source})
			}
		}
	}
	// Followed stacks: everything that belongs to the project now and is
	// not a saved source is added by the runner on the next run.
	for _, st := range j.FollowStacks {
		info, ok := projects[st.Project]
		if !ok {
			add(Drift{Code: "project_missing", Detail: st.Project})
			continue
		}
		for _, part := range remote.StackParts(st, scan.Containers, &info) {
			if covered(part.Path) {
				continue
			}
			detail := st.Project
			if part.Service != "" {
				detail += "/" + part.Service
			}
			add(Drift{Code: "stack_part_new", Detail: detail, Path: part.Path, Info: true})
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Code+out[a].Detail < out[b].Code+out[b].Detail })
	return out
}

// StackPartName returns the name the runner uses for a part of a followed
// stack in its run events ("project: path").
func StackPartName(d Drift) string {
	project, _, _ := strings.Cut(d.Detail, "/")
	return project + ": " + d.Path
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
