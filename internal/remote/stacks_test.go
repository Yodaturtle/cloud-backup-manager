package remote

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A followed stack backs up everything that belongs to the project on
// every run: also volumes and files added after the job was saved. Caches,
// excluded services, Docker's socket and build contexts (only the
// Dockerfile) stay out.
func TestFollowedStack(t *testing.T) {
	env, out := testEnv(t, 0)
	bin, state := fakeDocker(t)
	env.DockerBin = bin
	job := "0192f0a2-0000-7000-8000-0000000000f0"
	id := testIdentity
	// Saved sources: only the queue compose file. The stack follows.
	plan := Plan{SchemaVersion: 5, JobID: job, Name: "t", Hashing: "balanced", Compression: "fast",
		Sources: []PlanSource{{SourceID: "0192f0a2-0000-7000-8000-0000000000f1", Type: "filesystem", Path: "/srv/fixture/stacks/queue/compose.yml",
			Critical: true, MissingPolicy: "fail"}},
		Stacks: []PlanStack{{Project: "queue", SkipCaches: true}, {Project: "webapp", ExcludeServices: []string{"db"}, SkipCaches: true}}}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	ph := installPlan(t, env, out, plan)
	run1 := "0192f0a2-0000-7000-8000-0000000000f2"
	st, pkg := runOnce(t, env, out, job, run1, ph, id)
	has := func(p string) bool { _, ok := pkg.manifest[p]; return ok }
	for _, p := range []string{
		"/srv/fixture/docker-data/volumes/queue_spool/_data/inbox/msg1", // worker volume
		"/srv/fixture/stacks/queue/queue.env",                           // env file of the compose model
		"/srv/fixture/docker-data/volumes/webapp_data/_data",            // app volume
		"/srv/fixture/secrets/webapp/db_password",                       // compose secret
		"/srv/fixture/build/webapp/Dockerfile",                          // only the Dockerfile …
	} {
		if !has(p) {
			t.Errorf("missing %s", p)
		}
	}
	for _, p := range []string{
		"/srv/fixture/docker-data/volumes/queue_cache/_data/dump.rdb", // cache
		"/srv/fixture/docker-data/volumes/webapp_db/_data/ibdata1",    // excluded service
		"/var/run/docker.sock",
	} {
		if has(p) {
			t.Errorf("must not be backed up: %s", p)
		}
	}
	for p := range pkg.manifest {
		if strings.HasPrefix(p, "/srv/fixture/build/webapp/") && p != "/srv/fixture/build/webapp/Dockerfile" {
			t.Errorf("build context backed up: %s", p)
		}
	}
	added := 0
	for _, e := range st.Events {
		if e.Code == "stack_part_added" {
			added++
		}
	}
	if added == 0 {
		t.Fatalf("no stack_part_added events: %+v", st.Events)
	}
	if RunnerMain([]string{"commit", "--run", run1}, env) != 0 {
		t.Fatalf("commit: %s", out)
	}
	out.Reset()

	// The stack changes: worker gets a new volume.
	os.MkdirAll("/srv/fixture/docker-data/volumes/queue_new/_data", 0o755)
	os.WriteFile("/srv/fixture/docker-data/volumes/queue_new/_data/new.txt", []byte("new"), 0o644)
	raw, _ := os.ReadFile(filepath.Join(state, "inspect.json"))
	var list []map[string]any
	json.Unmarshal(raw, &list)
	for _, c := range list {
		if c["Name"] == "/queue-worker" {
			c["Mounts"] = append(c["Mounts"].([]any), map[string]any{"Type": "volume", "Name": "queue_new",
				"Source": "/srv/fixture/docker-data/volumes/queue_new/_data", "Destination": "/new", "Driver": "local", "RW": true})
		}
	}
	raw, _ = json.Marshal(list)
	os.WriteFile(filepath.Join(state, "inspect.json"), raw, 0o644)
	st, pkg = runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000f3", ph, id)
	if _, ok := pkg.manifest["/srv/fixture/docker-data/volumes/queue_new/_data/new.txt"]; !ok {
		t.Fatalf("new volume of the followed stack not backed up; events %+v", st.Events)
	}
	// Stable source ids across runs.
	if stackSourceID(job, "/x") != stackSourceID(job, "/x") || !ValidUUID(stackSourceID(job, "/x")) {
		t.Fatal("stack source ids must be stable UUIDs")
	}
	// Older schemas refuse followed stacks.
	plan.SchemaVersion = 4
	if plan.Validate() == nil {
		t.Fatal("schema 4 plan with followed stacks accepted")
	}
}

func TestStackPartsSkipsDangerousMounts(t *testing.T) {
	cs := []DockerContainer{{Project: "p", Service: "s", Image: "app", Mounts: []DockerMount{
		{Type: "bind", Source: "/"}, {Type: "bind", Source: "/var/run/docker.sock"}, {Type: "bind", Source: "/proc"},
		{Type: "bind", Source: "/var/lib/docker"}, {Type: "volume", Name: "nfs", Source: "/mnt/nfs", Driver: "nfs"},
		{Type: "tmpfs", Source: "/tmp"}, {Type: "bind", Source: "/srv/app/data"},
	}}}
	parts := StackParts(PlanStack{Project: "p"}, cs, &ComposeInfo{Project: "p"})
	if len(parts) != 1 || parts[0].Path != "/srv/app/data" {
		t.Fatalf("parts: %+v", parts)
	}
}
