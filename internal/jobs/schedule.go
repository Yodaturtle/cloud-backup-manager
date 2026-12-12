package jobs

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Schedule describes when a job runs automatically. Times are
// wall-clock times in the job's IANA time zone, so DST changes keep the
// configured local time.
type Schedule struct {
	Type       string `json:"type"`                   // manual, daily, weekly, monthly, custom
	Cron       string `json:"cron,omitempty"`         // custom: five-field cron expression
	Time       string `json:"time,omitempty"`         // HH:MM
	Weekdays   []int  `json:"weekdays,omitempty"`     // 0 = Sunday … 6 = Saturday
	DayOfMonth int    `json:"day_of_month,omitempty"` // 1..31; shorter months use their last day
}

func (s Schedule) validate() error {
	switch s.Type {
	case "manual":
		return nil
	case "daily", "weekly", "monthly":
	case "custom":
		c, err := parseCron(s.Cron)
		if err != nil {
			return err
		}
		if _, ok := c.next(time.Now(), time.UTC); !ok {
			return errors.New("the expression never matches")
		}
		return nil
	default:
		return errors.New("must be manual, daily, weekly, monthly or custom")
	}
	if _, _, err := parseClock(s.Time); err != nil {
		return err
	}
	if s.Type == "weekly" {
		if len(s.Weekdays) == 0 || len(s.Weekdays) > 7 {
			return errors.New("select at least one weekday")
		}
		seen := map[int]bool{}
		for _, d := range s.Weekdays {
			if d < 0 || d > 6 || seen[d] {
				return errors.New("invalid weekday")
			}
			seen[d] = true
		}
	}
	if s.Type == "monthly" && (s.DayOfMonth < 1 || s.DayOfMonth > 31) {
		return errors.New("day of month must be between 1 and 31")
	}
	return nil
}

// normalized removes fields that do not belong to the type.
func (s Schedule) normalized() Schedule {
	out := Schedule{Type: s.Type}
	if s.Type == "manual" {
		return out
	}
	if s.Type == "custom" {
		out.Cron = strings.Join(strings.Fields(s.Cron), " ")
		return out
	}
	out.Time = s.Time
	if s.Type == "weekly" {
		out.Weekdays = append([]int(nil), s.Weekdays...)
		sort.Ints(out.Weekdays)
	}
	if s.Type == "monthly" {
		out.DayOfMonth = s.DayOfMonth
	}
	return out
}

func parseClock(v string) (int, int, error) {
	var h, m int
	if len(v) != 5 || v[2] != ':' {
		return 0, 0, errors.New("time must be HH:MM")
	}
	if _, err := fmt.Sscanf(v, "%02d:%02d", &h, &m); err != nil || h > 23 || m > 59 || h < 0 || m < 0 {
		return 0, 0, errors.New("time must be HH:MM")
	}
	return h, m, nil
}

// Next returns the first execution strictly after t, or false for manual
// schedules.
func (s Schedule) Next(t time.Time, loc *time.Location) (time.Time, bool) {
	if s.Type == "manual" {
		return time.Time{}, false
	}
	if s.Type == "custom" {
		c, err := parseCron(s.Cron)
		if err != nil {
			return time.Time{}, false
		}
		return c.next(t, loc)
	}
	h, m, err := parseClock(s.Time)
	if err != nil {
		return time.Time{}, false
	}
	local := t.In(loc)
	for i := 0; i < 400; i++ {
		day := time.Date(local.Year(), local.Month(), local.Day()+i, 0, 0, 0, 0, loc)
		if !s.matches(day) {
			continue
		}
		// time.Date moves non-existent local times (spring DST gap) forward.
		cand := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
		if cand.After(t) {
			return cand.UTC(), true
		}
	}
	return time.Time{}, false
}

// Previous returns the last execution at or before t (for missed runs).
func (s Schedule) Previous(t time.Time, loc *time.Location) (time.Time, bool) {
	if s.Type == "manual" {
		return time.Time{}, false
	}
	if s.Type == "custom" {
		c, err := parseCron(s.Cron)
		if err != nil {
			return time.Time{}, false
		}
		return c.previous(t, loc)
	}
	h, m, err := parseClock(s.Time)
	if err != nil {
		return time.Time{}, false
	}
	local := t.In(loc)
	for i := 0; i < 400; i++ {
		day := time.Date(local.Year(), local.Month(), local.Day()-i, 0, 0, 0, 0, loc)
		if !s.matches(day) {
			continue
		}
		cand := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
		if !cand.After(t) {
			return cand.UTC(), true
		}
	}
	return time.Time{}, false
}

func (s Schedule) matches(day time.Time) bool {
	switch s.Type {
	case "daily":
		return true
	case "weekly":
		for _, d := range s.Weekdays {
			if int(day.Weekday()) == d {
				return true
			}
		}
		return false
	case "monthly":
		last := time.Date(day.Year(), day.Month()+1, 0, 0, 0, 0, 0, day.Location()).Day()
		want := s.DayOfMonth
		if want > last {
			want = last
		}
		return day.Day() == want
	}
	return false
}
