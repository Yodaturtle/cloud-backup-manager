package jobs

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"cloudbackupmanager/internal/testutil"
)

// TestLoadJobList measures the job list with 50 servers, 200 jobs and a
// long history. Run with CBM_LOAD_TEST=1.
func TestLoadJobList(t *testing.T) {
	if os.Getenv("CBM_LOAD_TEST") == "" {
		t.Skip("set CBM_LOAD_TEST=1")
	}
	ctx := context.Background()
	db := testutil.DB(t)
	tx, _ := db.Begin()
	for s := 0; s < 50; s++ {
		tx.Exec(`INSERT INTO servers (id, name, host, ssh_port, username, auth_type, created_at, updated_at) VALUES (?, ?, 'h', 22, 'u', 'password', 'x', 'x')`,
			fmt.Sprintf("s%02d", s), fmt.Sprintf("server %02d", s))
	}
	for j := 0; j < 200; j++ {
		id := fmt.Sprintf("j%03d", j)
		tx.Exec(`INSERT INTO backup_jobs (id, server_id, name, created_at, updated_at) VALUES (?, ?, ?, 'x', 'x')`, id, fmt.Sprintf("s%02d", j%50), "job "+id)
		for k := 0; k < 3; k++ {
			if _, err := tx.Exec(`INSERT INTO job_sources (id, job_id, source_type, source_config_json, sort_order, created_at, updated_at)
				VALUES (?, ?, 'filesystem', ?, ?, 'x', 'x')`, fmt.Sprintf("%s-src%d", id, k), id, fmt.Sprintf(`{"path":"/srv/%d","recursive":true}`, k), k); err != nil {
				t.Fatal(err)
			}
		}
		for r := 0; r < 100; r++ {
			at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(r) * time.Hour).Format(time.RFC3339Nano)
			mustExec(t, tx, `INSERT INTO backup_runs (id, job_id, trigger, status, current_phase, created_at, updated_at, finished_at) VALUES (?, ?, 'scheduled', 'completed', 'completed', ?, ?, ?)`,
				fmt.Sprintf("%s-r%03d", id, r), id, at, at, at)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	st := NewStore(db)
	start := time.Now()
	list, err := st.List(ctx, "")
	if err != nil || len(list) != 200 {
		t.Fatalf("list: %v %d", err, len(list))
	}
	t.Logf("job list with 200 jobs, 600 sources, 20000 runs: %v", time.Since(start))
	if len(list[0].Sources) != 3 || list[0].LastRun == nil {
		t.Fatalf("incomplete job data: %+v", list[0])
	}
}

func mustExec(t *testing.T, tx interface {
	Exec(string, ...any) (sql.Result, error)
}, q string, args ...any) {
	if _, err := tx.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}
