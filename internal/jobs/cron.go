package jobs

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// cronSpec is a parsed five-field cron expression (minute hour day-of-month
// month day-of-week) evaluated in the job's time zone.
type cronSpec struct {
	min, hour, dom, mon, dow [64]bool
	domAny, dowAny           bool
}

func parseCronField(f string, lo, hi int, set *[64]bool) (bool, error) {
	any := f == "*"
	for _, part := range strings.Split(f, ",") {
		step := 1
		if i := strings.IndexByte(part, '/'); i >= 0 {
			s, err := strconv.Atoi(part[i+1:])
			if err != nil || s < 1 || s > hi {
				return false, fmt.Errorf("invalid step in %q", f)
			}
			step, part = s, part[:i]
		}
		a, b := lo, hi
		switch {
		case part == "*":
		case strings.Contains(part, "-"):
			x, y, _ := strings.Cut(part, "-")
			var err1, err2 error
			a, err1 = strconv.Atoi(x)
			b, err2 = strconv.Atoi(y)
			if err1 != nil || err2 != nil || a > b {
				return false, fmt.Errorf("invalid range in %q", f)
			}
		default:
			v, err := strconv.Atoi(part)
			if err != nil {
				return false, fmt.Errorf("invalid value in %q", f)
			}
			a, b = v, v
			if step > 1 {
				b = hi
			}
		}
		if a < lo || b > hi {
			return false, fmt.Errorf("value out of range in %q (%d-%d)", f, lo, hi)
		}
		for v := a; v <= b; v += step {
			set[v] = true
		}
	}
	return any, nil
}

func parseCron(expr string) (*cronSpec, error) {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, errors.New("a cron expression has five fields: minute hour day month weekday")
	}
	c := &cronSpec{}
	var err error
	if _, err = parseCronField(fields[0], 0, 59, &c.min); err != nil {
		return nil, err
	}
	if _, err = parseCronField(fields[1], 0, 23, &c.hour); err != nil {
		return nil, err
	}
	if c.domAny, err = parseCronField(fields[2], 1, 31, &c.dom); err != nil {
		return nil, err
	}
	if _, err = parseCronField(fields[3], 1, 12, &c.mon); err != nil {
		return nil, err
	}
	if c.dowAny, err = parseCronField(fields[4], 0, 7, &c.dow); err != nil {
		return nil, err
	}
	if c.dow[7] {
		c.dow[0] = true // 7 is Sunday as well
	}
	return c, nil
}

// dayMatches follows the classic cron rule: if both day-of-month and
// day-of-week are restricted, either may match.
func (c *cronSpec) dayMatches(d time.Time) bool {
	if !c.mon[int(d.Month())] {
		return false
	}
	dom, dow := c.dom[d.Day()], c.dow[int(d.Weekday())]
	switch {
	case c.domAny && c.dowAny:
		return true
	case c.domAny:
		return dow
	case c.dowAny:
		return dom
	}
	return dom || dow
}

// next returns the first execution after t (searching up to five years).
func (c *cronSpec) next(t time.Time, loc *time.Location) (time.Time, bool) {
	local := t.In(loc)
	for i := 0; i < 5*366; i++ {
		day := time.Date(local.Year(), local.Month(), local.Day()+i, 0, 0, 0, 0, loc)
		if !c.dayMatches(day) {
			continue
		}
		for h := 0; h < 24; h++ {
			if !c.hour[h] {
				continue
			}
			for m := 0; m < 60; m++ {
				if !c.min[m] {
					continue
				}
				cand := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
				if cand.After(t) {
					return cand.UTC(), true
				}
			}
		}
	}
	return time.Time{}, false
}

// previous returns the last execution at or before t (up to one year back).
func (c *cronSpec) previous(t time.Time, loc *time.Location) (time.Time, bool) {
	local := t.In(loc)
	for i := 0; i < 366; i++ {
		day := time.Date(local.Year(), local.Month(), local.Day()-i, 0, 0, 0, 0, loc)
		if !c.dayMatches(day) {
			continue
		}
		for h := 23; h >= 0; h-- {
			if !c.hour[h] {
				continue
			}
			for m := 59; m >= 0; m-- {
				if !c.min[m] {
					continue
				}
				cand := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
				if !cand.After(t) {
					return cand.UTC(), true
				}
			}
		}
	}
	return time.Time{}, false
}
