package jobs

import (
	"cloudbackupmanager/internal/remote"
	"strings"
	"testing"
	"time"
)

func TestScheduleNextAndDST(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	daily := Schedule{Type: "daily", Time: "03:00"}
	// Across the spring DST switch (2026-03-29) the local time stays 03:00.
	start := time.Date(2026, 3, 28, 1, 0, 0, 0, berlin)
	n1, _ := daily.Next(start, berlin)
	n2, _ := daily.Next(n1, berlin)
	if n1.In(berlin).Hour() != 3 || n2.In(berlin).Hour() != 3 || n2.Sub(n1) != 23*time.Hour {
		t.Fatalf("DST: %v %v", n1.In(berlin), n2.In(berlin))
	}
	weekly := Schedule{Type: "weekly", Time: "22:15", Weekdays: []int{1, 4}} // Monday, Thursday
	n, _ := weekly.Next(time.Date(2026, 9, 30, 0, 0, 0, 0, berlin), berlin)  // Wednesday
	if n.In(berlin).Weekday() != time.Thursday || n.In(berlin).Hour() != 22 {
		t.Fatalf("weekly: %v", n.In(berlin))
	}
	monthly := Schedule{Type: "monthly", Time: "01:00", DayOfMonth: 31}
	n, _ = monthly.Next(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), time.UTC)
	if n.Day() != 28 || n.Month() != time.February {
		t.Fatalf("monthly short month: %v", n)
	}
	prev, _ := daily.Previous(time.Date(2026, 9, 30, 4, 0, 0, 0, berlin), berlin)
	if prev.In(berlin).Day() != 30 || prev.In(berlin).Hour() != 3 {
		t.Fatalf("previous: %v", prev.In(berlin))
	}
	if _, ok := (Schedule{Type: "manual"}).Next(time.Now(), time.UTC); ok {
		t.Fatal("manual schedule must not run")
	}
}

func TestInputValidation(t *testing.T) {
	in := Input{Name: " Example ", Retention: 3, Schedule: Schedule{Type: "daily", Time: "03:00"}, Sources: []Source{
		{Path: "/srv/stacks", Recursive: true}, {Path: "/srv/stacks/configs", Recursive: true}, {Path: "/etc/example/app.conf"}}}
	f, w := in.Validate()
	if len(f) != 0 || in.Name != "Example" || in.Timezone != "UTC" || in.Sources[0].MissingPolicy != "fail" || in.Sources[0].ID == "" {
		t.Fatalf("valid input: %v %+v", f, in)
	}
	if len(w) != 1 || w[0].Code != "SOURCE_COVERED" || w[0].Path != "/srv/stacks/configs" {
		t.Fatalf("warnings: %+v", w)
	}
	bad := Input{Name: "", Retention: 0, Schedule: Schedule{Type: "weekly", Time: "25:00"}, Timezone: "Mars/Base",
		Sources: []Source{{Path: "relative"}, {Path: "/proc/1"}, {Path: "/srv", Excludes: []string{""}}, {Path: "/srv"}}}
	f, _ = bad.Validate()
	for _, k := range []string{"name", "retention", "schedule", "timezone", "sources.0.path", "sources.1.path", "sources.3.path"} {
		if f[k] == "" {
			t.Errorf("missing error %s (%v)", k, f)
		}
	}
}

func TestPlanDeterministic(t *testing.T) {
	j := &Job{ID: "0192f0a2-0000-7000-8000-00000000000a", Name: "x", Hashing: "balanced", Compression: "fast",
		Sources: []Source{{ID: "0192f0a2-0000-7000-8000-0000000000b1", Path: "/srv", Recursive: true, MissingPolicy: "fail"}}}
	_, _, h1, err := BuildPlan(j)
	_, _, h2, _ := BuildPlan(j)
	if err != nil || h1 != h2 || len(h1) != 64 {
		t.Fatalf("plan hash: %v %s %s", err, h1, h2)
	}
	j.Sources[0].Critical = true
	if _, _, h3, _ := BuildPlan(j); h3 == h1 {
		t.Fatal("plan hash must change with the plan")
	}
}

func TestCronSchedule(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	s := Schedule{Type: "custom", Cron: "30 2,14 * * 1-5"} // weekdays 02:30 and 14:30
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 10, 2, 15, 0, 0, 0, berlin) // Friday 15:00
	n, _ := s.Next(start, berlin)
	if l := n.In(berlin); l.Weekday() != time.Monday || l.Hour() != 2 || l.Minute() != 30 {
		t.Fatalf("next: %v", l)
	}
	p, _ := s.Previous(start, berlin)
	if l := p.In(berlin); l.Weekday() != time.Friday || l.Hour() != 14 {
		t.Fatalf("previous: %v", l)
	}
	every := Schedule{Type: "custom", Cron: "*/15 * * * *"}
	a, _ := every.Next(time.Date(2026, 1, 1, 10, 7, 0, 0, time.UTC), time.UTC)
	if a.Minute() != 15 {
		t.Fatalf("step: %v", a)
	}
	// Day-of-month OR day-of-week when both are restricted.
	or := Schedule{Type: "custom", Cron: "0 0 1 * 0"}
	d, _ := or.Next(time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC), time.UTC) // Friday → Sunday 4th
	if d.Day() != 4 {
		t.Fatalf("dom/dow: %v", d)
	}
	for _, bad := range []string{"", "* * * *", "60 * * * *", "* 24 * * *", "0 0 31 2 *", "a b c d e", "5-1 * * * *"} {
		if (Schedule{Type: "custom", Cron: bad}).validate() == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	j := &Job{Schedule: Schedule{Type: "custom", Cron: "0 */6 * * *"}, Timezone: "UTC"}
	if g := GraceHours(j); g != 1 {
		t.Errorf("custom grace: %d", g)
	}
}

func TestStackConsistencyNormalization(t *testing.T) {
	c := normalizeConsistency(remote.Consistency{Mode: "stacks", Stacks: []remote.StackRule{
		{Project: "b", Mode: "stop_compose", Containers: []string{"x"}},
		{Project: "a", Mode: "stop_containers", Containers: []string{"a-db", "a-db", " a-app "}},
		{Project: "c", Mode: "live"},
	}})
	if len(c.Stacks) != 2 || c.Stacks[0].Project != "a" || len(c.Stacks[0].Containers) != 2 || c.Stacks[1].Containers != nil {
		t.Fatalf("normalized: %+v", c)
	}
	if n := normalizeConsistency(remote.Consistency{Mode: "stacks", Stacks: []remote.StackRule{{Project: "c", Mode: "live"}}}); n.Mode != "live" {
		t.Fatalf("only live rules: %+v", n)
	}
	j := &Job{ID: "0192f0a2-0000-7000-8000-00000000000a", Name: "n", Hashing: "balanced", Compression: "fast", Consistency: c,
		Sources: []Source{{ID: "0192f0a2-0000-7000-8000-0000000000b1", Path: "/srv", Recursive: true, MissingPolicy: "fail"}}}
	p, _, _, err := BuildPlan(j)
	if err != nil || p.SchemaVersion != 3 {
		t.Fatalf("plan: %v %+v", err, p)
	}
	if r := StackRules(remote.Consistency{Mode: "stop_compose", Project: "p"}); len(r) != 1 || r[0].Mode != "stop_compose" {
		t.Fatalf("legacy rules: %+v", r)
	}
}

func TestFollowStacksPlan(t *testing.T) {
	in := Input{Name: "x", Retention: 1, Hashing: "balanced", Compression: "fast", Schedule: Schedule{Type: "manual"}, Timezone: "UTC",
		Sources: []Source{{Path: "/srv/projects/web/compose.yml", Origin: &Origin{Kind: "docker", Role: "compose_file", Project: "web"}},
			{Path: "/etc/hosts"}},
		FollowStacks: []remote.PlanStack{{Project: "web", ExcludeServices: []string{"cache", "cache", "bad name!"}}, {Project: "web"}, {Project: "../x"}}}
	f, _ := in.Validate()
	if f["follow_stacks"] == "" {
		t.Fatal("invalid project name accepted")
	}
	// The invalid entry was dropped by the normalization.
	f, _ = in.Validate()
	if len(f) != 0 || len(in.FollowStacks) != 1 || strings.Join(in.FollowStacks[0].ExcludeServices, ",") != "cache" || !in.FollowStacks[0].SkipCaches {
		t.Fatalf("normalized: %v %+v", f, in.FollowStacks)
	}
	j := &Job{ID: "0192f0a2-0000-7000-8000-000000000001", Name: "x", Hashing: "balanced", Compression: "fast", Sources: in.Sources,
		FollowStacks: in.FollowStacks}
	p, _, _, err := BuildPlan(j)
	if err != nil || p.SchemaVersion != 5 || len(p.Stacks) != 1 {
		t.Fatalf("plan: %v %+v", err, p)
	}
	// Saved sources of a followed stack may disappear with a warning.
	if p.Sources[0].MissingPolicy != "warn" || p.Sources[1].MissingPolicy != "fail" {
		t.Fatalf("missing policies: %+v", p.Sources)
	}
}
