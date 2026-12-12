package engine

import (
	"testing"
	"time"

	"cloudbackupmanager/internal/jobs"
)

func TestHealth(t *testing.T) {
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	daily := &jobs.Job{Enabled: true, Schedule: jobs.Schedule{Type: "daily", Time: "03:00"}, CreatedAt: now.Add(-100 * 24 * time.Hour)}
	ok := &Run{Status: StatusCompleted}
	ago := func(h int) *time.Time { t := now.Add(-time.Duration(h) * time.Hour); return &t }
	cases := []struct {
		name          string
		job           *jobs.Job
		last          *Run
		newest        *time.Time
		corrupt       bool
		verified      *time.Time
		health, cause string
	}{
		{"healthy", daily, ok, ago(9), false, ago(24), "healthy", ""},
		{"failed", daily, &Run{Status: StatusFailed}, ago(9), false, ago(24), "error", ReasonLastRunFailed},
		{"corrupt", daily, ok, ago(9), true, ago(24), "error", ReasonCorrupt},
		// Daily at 03:00, grace 6 h; now is 12:00.
		{"one missed", daily, ok, ago(30), false, ago(24), "warning", ReasonRunMissed}, // yesterday 06:00: today's 03:00 + 6 h passed
		{"two missed", daily, ok, ago(34), false, ago(24), "error", ReasonSLAExceeded}, // yesterday 02:00: both 03:00 runs missed
		{"within grace", daily, ok, ago(4), false, ago(24), "healthy", ""},
		{"verification overdue", daily, ok, ago(9), false, ago(24 * 60), "warning", ReasonVerificationOverdue},
		{"never", &jobs.Job{Enabled: true, Schedule: jobs.Schedule{Type: "daily", Time: "03:00"}, CreatedAt: now}, nil, nil, false, nil, "unknown", ReasonNeverSuccessful},
		{"disabled", &jobs.Job{Enabled: false}, ok, ago(1), false, nil, "unknown", ReasonDisabled},
	}
	for _, c := range cases {
		h, r := Health(c.job, c.last, c.newest, c.corrupt, false, c.verified, 30, 0, now)
		if h != c.health || r != c.cause {
			t.Errorf("%s: got %s/%s, want %s/%s", c.name, h, r, c.health, c.cause)
		}
	}
	if h, r := Health(daily, ok, ago(9), false, true, ago(24), 30, 0, now); h != "warning" || r != ReasonDockerDrift {
		t.Errorf("drift: %s %s", h, r)
	}
	if h, r := Health(daily, ok, ago(9), false, false, ago(24), 30, 90, now); h != "warning" || r != ReasonRestoreTestOverdue {
		t.Errorf("restore test: %s %s", h, r)
	}
	tested := *daily
	tested.LastTestRestoreAt = ago(24 * 10)
	if h, _ := Health(&tested, ok, ago(9), false, false, ago(24), 30, 90, now); h != "healthy" {
		t.Errorf("recent test restore: %s", h)
	}
	// A weekly job is not reported between two planned runs.
	weekly := &jobs.Job{Enabled: true, Schedule: jobs.Schedule{Type: "weekly", Time: "03:00", Weekdays: []int{1}}, CreatedAt: now.Add(-100 * 24 * time.Hour)}
	if h, r := Health(weekly, ok, ago(2*24), false, false, ago(24), 30, 0, now); h != "healthy" {
		t.Errorf("weekly between runs: %s %s", h, r)
	}
	if h, r := Health(weekly, ok, ago(9*24), false, false, ago(24), 30, 0, now); h != "warning" || r != ReasonRunMissed {
		t.Errorf("weekly missed: %s %s", h, r)
	}
	if g := jobs.GraceHours(weekly); g != 24 {
		t.Errorf("weekly grace %d", g)
	}
	if g := jobs.GraceHours(daily); g != 6 {
		t.Errorf("daily grace %d", g)
	}
}

func TestVerificationDue(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	created := now.Add(-40 * day)
	if !VerificationDue(created, nil, 30, 0, now) {
		t.Error("never verified job older than the interval must be due")
	}
	recent := now.Add(-2 * day)
	if VerificationDue(created, &recent, 30, 0, now) {
		t.Error("recently verified job must not be due")
	}
	old := now.Add(-33 * day)
	if !VerificationDue(created, &old, 30, 0, now) || VerificationDue(created, &old, 30, 7*day, now) {
		t.Error("grace for the warning")
	}
	if VerificationDue(created, nil, 0, 0, now) {
		t.Error("interval 0 disables verification")
	}
}
