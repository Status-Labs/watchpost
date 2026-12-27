package agent

import (
	"errors"
	"strings"
	"time"
)

type weekly struct {
	day          time.Weekday
	hour, minute int
}

// parseWeekly reads a day and time, such as "monday 09:00".
func parseWeekly(s string) (*weekly, error) {
	day, at, _ := strings.Cut(strings.ToLower(strings.TrimSpace(s)), " ")
	t, err := time.Parse("15:04", strings.TrimSpace(at))
	for d := time.Sunday; d <= time.Saturday; d++ {
		if err == nil && day == strings.ToLower(d.String()) {
			return &weekly{d, t.Hour(), t.Minute()}, nil
		}
	}
	return nil, errors.New(`use a day and time, such as "monday 09:00"`)
}

// last is the latest time the summary was due, in the server's time zone.
func (w *weekly) last(now time.Time) time.Time {
	back := (int(now.Weekday()) - int(w.day) + 7) % 7
	t := time.Date(now.Year(), now.Month(), now.Day()-back, w.hour, w.minute, 0, 0, now.Location())
	if t.After(now) {
		t = t.AddDate(0, 0, -7)
	}
	return t
}
