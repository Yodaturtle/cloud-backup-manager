package remote

import (
	"os"
	"path/filepath"
	"testing"
)

// A canceled test restore leaves partly written data below the test
// restore root; restore-cleanup removes exactly that directory and never
// anything outside the test root.
func TestRestoreCleanupRemovesTestData(t *testing.T) {
	env, _ := testEnv(t, 0)
	id := "0192f0a2-0000-7000-8000-0000000000c1"
	job := "0192f0a2-0000-7000-8000-0000000000c2"
	testRoot := TestRestoreRoot + "/" + job
	os.MkdirAll(env.path(testRoot+"/srv/data"), 0o755)
	os.WriteFile(env.path(testRoot+"/srv/data/file"), []byte("x"), 0o644)
	other := env.path("/srv/data/file")
	os.MkdirAll(filepath.Dir(other), 0o755)
	os.WriteFile(other, []byte("original"), 0o644)
	os.MkdirAll(env.restoreDir(id), 0o700)
	os.WriteFile(filepath.Join(env.restoreDir(id), "test-root"), []byte(testRoot), 0o600)
	if _, err := env.restoreCleanup(id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(env.path(testRoot)); !os.IsNotExist(err) {
		t.Error("test data not removed")
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != "original" {
		t.Error("data outside the test root was touched")
	}
	// A manipulated marker outside the test root is ignored.
	os.MkdirAll(env.restoreDir(id), 0o700)
	os.WriteFile(filepath.Join(env.restoreDir(id), "test-root"), []byte("/srv/data"), 0o600)
	env.restoreCleanup(id)
	if _, err := os.Stat(other); err != nil {
		t.Error("cleanup removed data outside the test root")
	}
}
