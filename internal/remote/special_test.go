package remote

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Sockets and named pipes (e.g. a service's private/ and public/ socket
// directories) are runtime communication endpoints: they are counted in one
// event each instead of one warning per file, so a normal backup of such a
// service is not reported as "successful with warnings".
func TestSocketsAndPipesAreCountedNotWarned(t *testing.T) {
	env, out := testEnv(t, 0)
	dir := t.TempDir()
	data := filepath.Join(dir, "spool")
	os.MkdirAll(filepath.Join(data, "public"), 0o755)
	os.WriteFile(filepath.Join(data, "queue.txt"), []byte("mail"), 0o644)
	if err := syscall.Mkfifo(filepath.Join(data, "public", "pickup"), 0o622); err != nil {
		t.Skip("mkfifo not available:", err)
	}
	l, err := net.Listen("unix", filepath.Join(data, "app.sock"))
	if err != nil {
		t.Skip("unix sockets not available:", err)
	}
	defer l.Close()
	job := "0192f0a2-0000-7000-8000-0000000000e0"
	id := testIdentity
	ph := installPlan(t, env, out, planWith(job, data, nil))
	st, pkg := runOnce(t, env, out, job, "0192f0a2-0000-7000-8000-0000000000e1", ph, id)
	if len(st.Warnings) != 0 {
		t.Fatalf("warnings for sockets/pipes: %v", st.Warnings)
	}
	got := map[string]string{}
	for _, e := range st.Events {
		got[e.Code] = e.Name
	}
	if got["sockets_skipped"] != "1" || got["fifos_skipped"] != "1" {
		t.Fatalf("events: %+v", st.Events)
	}
	if _, ok := pkg.manifest[filepath.Join(data, "queue.txt")]; !ok {
		t.Fatal("regular file missing")
	}
}
