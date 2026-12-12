package docker

import (
	"testing"

	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/remote"
)

func TestHints(t *testing.T) {
	for img, db := range map[string]bool{"mariadb:10.11": true, "docker.io/library/postgres:16": true, "webapp:29": false, "mysql": true, "my-mysqlish-app": false} {
		if IsDatabaseImage(img) != db {
			t.Errorf("database %s", img)
		}
	}
	if !IsCacheImage("redis:7-alpine") || IsCacheImage("webapp") {
		t.Error("cache hint")
	}
}

func TestDetectDrift(t *testing.T) {
	scan := &remote.DockerScan{Available: true,
		Containers: []remote.DockerContainer{{ID: "a", Name: "web-app", Project: "webapp", Service: "app",
			Mounts: []remote.DockerMount{{Type: "volume", Name: "app_data", Source: "/var/lib/srv/stacks/volumes/app_data/_data"},
				{Type: "bind", Source: "/srv/stacks/configs/webapp/new.ini", Destination: "/etc/new.ini"}}}},
		Volumes:  []remote.DockerVolume{{Name: "app_data"}},
		Projects: []remote.ComposeInfo{{Project: "webapp", ConfigFiles: []string{"/srv/stacks/projects/webapp/compose.yaml"}}},
	}
	o := func(role, service, volume string) *jobs.Origin {
		return &jobs.Origin{Kind: "docker", Role: role, Project: "webapp", Service: service, Volume: volume}
	}
	j := &jobs.Job{Sources: []jobs.Source{
		{Path: "/var/lib/srv/stacks/volumes/app_data/_data", Recursive: true, Origin: o("volume", "app", "app_data")},
		{Path: "/var/lib/srv/stacks/volumes/old_data/_data", Recursive: true, Origin: o("volume", "app", "old_data")},
		{Path: "/srv/stacks/projects/webapp/compose.yml", Origin: o("compose_file", "", "")},
		{Path: "/x", Origin: o("volume", "redis", "cache_data")},
	}}
	got := map[string]bool{}
	for _, d := range DetectDrift(j, scan) {
		got[d.Code] = true
	}
	for _, want := range []string{"volume_missing", "compose_file_changed", "service_missing", "mount_added"} {
		if !got[want] {
			t.Errorf("missing drift %s (%v)", want, got)
		}
	}
	// Fully covered and unchanged: no drift.
	j.Sources = []jobs.Source{{Path: "/var/lib/srv/stacks/volumes/app_data/_data", Recursive: true, Origin: o("volume", "app", "app_data")},
		{Path: "/srv/stacks/configs/webapp", Recursive: true, Origin: o("profile", "", "")},
		{Path: "/srv/stacks/projects/webapp/compose.yaml", Origin: o("compose_file", "", "")}}
	if d := DetectDrift(j, scan); len(d) != 0 {
		t.Errorf("unexpected drift %+v", d)
	}
}

// A followed stack: new parts are informational (the runner adds them),
// they neither warn nor notify.
func TestDriftOfFollowedStack(t *testing.T) {
	scan := &remote.DockerScan{Available: true,
		Containers: []remote.DockerContainer{
			{ID: "a", Name: "app", Project: "web", Service: "app", Image: "example/app:1", Mounts: []remote.DockerMount{
				{Type: "volume", Name: "app_data", Source: "/var/lib/docker/volumes/app_data/_data", Driver: "local"},
				{Type: "bind", Source: "/srv/web/secrets/oidc", Destination: "/run/secrets/oidc"}}},
			{ID: "b", Name: "cache", Project: "web", Service: "cache", Image: "redis:7", Mounts: []remote.DockerMount{
				{Type: "volume", Name: "cache_vol", Source: "/var/lib/docker/volumes/cache_vol/_data", Driver: "local"}}},
		},
		Volumes:  []remote.DockerVolume{{Name: "app_data"}, {Name: "cache_vol"}},
		Projects: []remote.ComposeInfo{{Project: "web", ConfigFiles: []string{"/srv/projects/web/compose.yml"}}},
	}
	o := &jobs.Origin{Kind: "docker", Role: "compose_file", Project: "web"}
	j := &jobs.Job{Sources: []jobs.Source{{Path: "/srv/projects/web/compose.yml", Origin: o},
		{Path: "/var/lib/docker/volumes/app_data/_data", Recursive: true, Origin: &jobs.Origin{Kind: "docker", Role: "volume", Project: "web", Service: "app", Volume: "app_data"}}}}
	if w := Warnings(DetectDrift(j, scan)); len(w) == 0 {
		t.Fatal("without following, the new secret mount must be a warning")
	}
	j.FollowStacks = []remote.PlanStack{{Project: "web", SkipCaches: true}}
	d := DetectDrift(j, scan)
	if w := Warnings(d); len(w) != 0 {
		t.Fatalf("followed stack must not warn: %+v", w)
	}
	if len(d) != 1 || d[0].Code != "stack_part_new" || d[0].Path != "/srv/web/secrets/oidc" || !d[0].Info {
		t.Fatalf("info: %+v", d)
	}
}
