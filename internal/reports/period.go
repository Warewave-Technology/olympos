package reports

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Cadence is how often a definition makes a report.
type Cadence string

const (
	Weekly    Cadence = "weekly"
	Monthly   Cadence = "monthly"
	Quarterly Cadence = "quarterly"
)

// Schedule is when a definition's reports are made: the previous full period
// in the time zone, at send day and time. SendDay is the ISO weekday (1 =
// Monday … 7 = Sunday) of the week after a weekly period, else the day (1–28)
// of the month after a monthly period or of the first month after a quarter.
type Schedule struct {
	Cadence  Cadence
	SendDay  int
	SendTime string // HH:MM
	Location *time.Location
}

// NewSchedule checks and builds a Schedule.
func NewSchedule(c Cadence, sendDay int, sendTime, tz string) (Schedule, error) {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return Schedule{}, fmt.Errorf("time zone %q: %w", tz, err)
	}
	s := Schedule{Cadence: c, SendDay: sendDay, SendTime: sendTime, Location: loc}
	switch c {
	case Weekly:
		if sendDay < 1 || sendDay > 7 {
			return Schedule{}, fmt.Errorf("send day %d: a weekly report is sent on a weekday, 1 (Monday) to 7", sendDay)
		}
	case Monthly, Quarterly:
		if sendDay < 1 || sendDay > 28 {
			return Schedule{}, fmt.Errorf("send day %d: must be 1 to 28", sendDay)
		}
	default:
		return Schedule{}, fmt.Errorf("cadence %q: must be weekly, monthly or quarterly", c)
	}
	if _, _, err := s.clock(); err != nil {
		return Schedule{}, err
	}
	return s, nil
}

func (s Schedule) clock() (int, int, error) {
	h, m, ok := strings.Cut(s.SendTime, ":")
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if !ok || len(h) != 2 || len(m) != 2 || err1 != nil || err2 != nil || hh > 23 || mm > 59 {
		return 0, 0, fmt.Errorf("send time %q: must be HH:MM", s.SendTime)
	}
	return hh, mm, nil
}

// LocalPeriod is a report period in the definition's time zone: the days
// [Start, End), both local midnights.
type LocalPeriod struct{ Start, End time.Time }

// UTC is the period of whole UTC days that a local period's numbers cover:
// the same calendar dates, as UTC days. metrics_daily is by UTC day, so a
// report for November in Europe/Istanbul covers the UTC days 1 to 30
// November; its edges are off by the zone's offset (at most 14 hours), and
// every UTC day is in exactly one period of a definition.
func (p LocalPeriod) UTC() Period {
	return Period{Start: utcDate(p.Start), End: utcDate(p.End)}
}

// Last is the period's last day.
func (p LocalPeriod) Last() time.Time { return p.End.AddDate(0, 0, -1) }

func utcDate(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// periodAt is the period that contains t.
func (s Schedule) periodAt(t time.Time) LocalPeriod {
	t = t.In(s.Location)
	var start time.Time
	switch s.Cadence {
	case Weekly:
		wd := (int(t.Weekday()) + 6) % 7 // Monday = 0
		start = time.Date(t.Year(), t.Month(), t.Day()-wd, 0, 0, 0, 0, s.Location)
	case Monthly:
		start = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, s.Location)
	default:
		start = time.Date(t.Year(), t.Month()-(t.Month()-1)%3, 1, 0, 0, 0, 0, s.Location)
	}
	return LocalPeriod{Start: start, End: s.next(start)}
}

// next is the start of the period after the one starting at start.
func (s Schedule) next(start time.Time) time.Time {
	switch s.Cadence {
	case Weekly:
		return time.Date(start.Year(), start.Month(), start.Day()+7, 0, 0, 0, 0, s.Location)
	case Monthly:
		return time.Date(start.Year(), start.Month()+1, 1, 0, 0, 0, 0, s.Location)
	}
	return time.Date(start.Year(), start.Month()+3, 1, 0, 0, 0, 0, s.Location)
}

// prev is the period before p.
func (s Schedule) prev(p LocalPeriod) LocalPeriod {
	return s.periodAt(p.Start.AddDate(0, 0, -1))
}

// Next is the period after p.
func (s Schedule) Next(p LocalPeriod) LocalPeriod {
	return LocalPeriod{Start: p.End, End: s.next(p.End)}
}

// Previous is the period before p.
func (s Schedule) Previous(p LocalPeriod) LocalPeriod { return s.prev(p) }

// SendAt is when the report of p is due: send day and time after p ends.
func (s Schedule) SendAt(p LocalPeriod) time.Time {
	hh, mm, _ := s.clock()
	e := p.End
	return time.Date(e.Year(), e.Month(), e.Day()+s.SendDay-1, hh, mm, 0, 0, s.Location)
}

// maxDue bounds Due: two years of weekly periods and more.
const maxDue = 120

// Due lists the periods whose send time is in [from, now], oldest first.
func (s Schedule) Due(from, now time.Time) []LocalPeriod {
	// The latest period that can be due is the one before now's; its report
	// is sent within the 28 days after it, so it may not be due yet.
	p := s.prev(s.periodAt(now))
	if s.SendAt(p).After(now) {
		p = s.prev(p)
	}
	var out []LocalPeriod
	for ; len(out) < maxDue && !s.SendAt(p).Before(from); p = s.prev(p) {
		out = append(out, p)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Label names a period for people: "November 2026", "Q4 2026", or
// "Week of 23 Nov 2026" (its Monday).
func (s Schedule) Label(p LocalPeriod) string {
	switch s.Cadence {
	case Weekly:
		return "Week of " + p.Start.Format("2 Jan 2006")
	case Quarterly:
		return fmt.Sprintf("Q%d %d", (int(p.Start.Month())-1)/3+1, p.Start.Year())
	}
	return p.Start.Format("January 2006")
}

// ShortLabel names a period in a trend or a "vs" column: "Nov", "Q4",
// "23 Nov".
func (s Schedule) ShortLabel(p LocalPeriod) string {
	switch s.Cadence {
	case Weekly:
		return p.Start.Format("2 Jan")
	case Quarterly:
		return fmt.Sprintf("Q%d", (int(p.Start.Month())-1)/3+1)
	}
	return p.Start.Format("Jan")
}

// NextSend is the period whose report is sent next after t, and when.
func (s Schedule) NextSend(t time.Time) (LocalPeriod, time.Time) {
	p := s.prev(s.periodAt(t))
	if !s.SendAt(p).After(t) {
		p = s.periodAt(t)
	}
	return p, s.SendAt(p)
}

// LastFull is the last period that ended by t: what a preview at t shows.
func (s Schedule) LastFull(t time.Time) LocalPeriod { return s.prev(s.periodAt(t)) }

// Covers says which period a report covers, for the editor.
func (s Schedule) Covers() string {
	switch s.Cadence {
	case Weekly:
		return "Previous week, Monday to Sunday"
	case Quarterly:
		return "Previous calendar quarter"
	}
	return "Previous calendar month"
}
