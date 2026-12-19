package reports

import (
	"testing"
	"time"
)

func mustSchedule(t *testing.T, c Cadence, day int, tz string) Schedule {
	t.Helper()
	s, err := NewSchedule(c, day, "08:00", tz)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func dates(p LocalPeriod) string {
	return p.Start.Format(time.DateOnly) + ".." + p.Last().Format(time.DateOnly)
}

// The previous full period in the definition's time zone, its send time,
// and the UTC days its numbers cover.
func TestPeriods(t *testing.T) {
	cases := []struct {
		name      string
		cadence   Cadence
		day       int
		tz        string
		now       string
		period    string // the latest due period
		sendAt    string // UTC
		utc       string
		label     string
		nextLabel string
	}{
		{"monthly", Monthly, 1, "Europe/Istanbul", "2026-12-01T05:00:00Z", "2026-11-01..2026-11-30", "2026-12-01T05:00:00Z",
			"2026-11-01..2026-12-01", "November 2026", "December 2026"},
		{"monthly before the send time", Monthly, 1, "Europe/Istanbul", "2026-12-01T04:59:00Z", "2026-10-01..2026-10-31",
			"2026-11-01T05:00:00Z", "2026-10-01..2026-11-01", "October 2026", "November 2026"},
		{"monthly on the 5th", Monthly, 5, "UTC", "2026-12-04T23:00:00Z", "2026-10-01..2026-10-31", "2026-11-05T08:00:00Z",
			"2026-10-01..2026-11-01", "October 2026", "November 2026"},
		{"weekly on Monday", Weekly, 1, "Europe/Istanbul", "2026-11-30T05:00:00Z", "2026-11-23..2026-11-29", "2026-11-30T05:00:00Z",
			"2026-11-23..2026-11-30", "Week of 23 Nov 2026", "Week of 30 Nov 2026"},
		{"weekly on Sunday", Weekly, 7, "UTC", "2026-12-05T12:00:00Z", "2026-11-16..2026-11-22", "2026-11-29T08:00:00Z",
			"2026-11-16..2026-11-23", "Week of 16 Nov 2026", "Week of 23 Nov 2026"},
		{"weekly across a year", Weekly, 1, "UTC", "2027-01-04T09:00:00Z", "2026-12-28..2027-01-03", "2027-01-04T08:00:00Z",
			"2026-12-28..2027-01-04", "Week of 28 Dec 2026", "Week of 4 Jan 2027"},
		{"quarterly", Quarterly, 1, "America/New_York", "2027-01-01T13:00:00Z", "2026-10-01..2026-12-31", "2027-01-01T13:00:00Z",
			"2026-10-01..2027-01-01", "Q4 2026", "Q1 2027"},
		{"quarterly in May", Quarterly, 2, "UTC", "2026-05-20T00:00:00Z", "2026-01-01..2026-03-31", "2026-04-02T08:00:00Z",
			"2026-01-01..2026-04-01", "Q1 2026", "Q2 2026"},
		// The send time is in local time across a DST change: 08:00 in New
		// York is 12:00 UTC in summer, 13:00 in winter.
		{"monthly after DST", Monthly, 1, "America/New_York", "2026-11-01T12:30:00Z", "2026-09-01..2026-09-30",
			"2026-10-01T12:00:00Z", "2026-09-01..2026-10-01", "September 2026", "October 2026"},
		{"monthly in UTC+14", Monthly, 1, "Pacific/Kiritimati", "2026-11-30T18:00:00Z", "2026-11-01..2026-11-30",
			"2026-11-30T18:00:00Z", "2026-11-01..2026-12-01", "November 2026", "December 2026"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := mustSchedule(t, c.cadence, c.day, c.tz)
			now, _ := time.Parse(time.RFC3339, c.now)
			due := s.Due(now.AddDate(-1, 0, 0), now)
			if len(due) == 0 {
				t.Fatal("nothing due")
			}
			p := due[len(due)-1]
			if got := dates(p); got != c.period {
				t.Fatalf("period %s, want %s", got, c.period)
			}
			if got := s.SendAt(p).UTC().Format(time.RFC3339); got != c.sendAt {
				t.Errorf("send at %s, want %s", got, c.sendAt)
			}
			u := p.UTC()
			if got := u.Start.Format(time.DateOnly) + ".." + u.End.Format(time.DateOnly); got != c.utc {
				t.Errorf("UTC days %s, want %s", got, c.utc)
			}
			if s.Label(p) != c.label || s.Label(s.Next(p)) != c.nextLabel {
				t.Errorf("labels %q %q", s.Label(p), s.Label(s.Next(p)))
			}
			// Periods tile the calendar: the one before ends where this
			// one starts, and so do their UTC days.
			if prev := s.Previous(p); !prev.End.Equal(p.Start) || !prev.UTC().End.Equal(u.Start) {
				t.Errorf("previous %s does not end at %s", dates(prev), p.Start)
			}
		})
	}
}

// Due lists every missed period since from, oldest first, and nothing
// whose send time is before from.
func TestDue(t *testing.T) {
	s := mustSchedule(t, Weekly, 1, "UTC")
	from, _ := time.Parse(time.RFC3339, "2026-11-09T08:00:00Z")
	now, _ := time.Parse(time.RFC3339, "2026-11-25T12:00:00Z")
	var got []string
	for _, p := range s.Due(from, now) {
		got = append(got, dates(p))
	}
	want := []string{"2026-11-02..2026-11-08", "2026-11-09..2026-11-15", "2026-11-16..2026-11-22"}
	if len(got) != len(want) {
		t.Fatalf("due %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("due %v, want %v", got, want)
		}
	}
	if d := s.Due(now, now); len(d) != 0 {
		t.Fatalf("due since now: %v", d)
	}
	// A long outage is bounded.
	if d := s.Due(now.AddDate(-10, 0, 0), now); len(d) != maxDue {
		t.Fatalf("%d due, want %d", len(d), maxDue)
	}
}

func TestReadyAt(t *testing.T) {
	ist := mustSchedule(t, Monthly, 1, "Europe/Istanbul")
	kir := mustSchedule(t, Monthly, 1, "Pacific/Kiritimati")
	for _, c := range []struct {
		s    Schedule
		want string
	}{
		{ist, "2026-12-01T05:00:00Z"}, // the send time: the data is ready at 01:30
		{kir, "2026-12-01T01:30:00Z"}, // the send time (30 Nov 18:00 UTC) is before the 30th's UTC day ends
	} {
		now, _ := time.Parse(time.RFC3339, "2026-12-02T00:00:00Z")
		due := c.s.Due(now.AddDate(0, -1, 0), now)
		p := due[len(due)-1]
		if got := ReadyAt(Run{Period: p, SendAt: c.s.SendAt(p)}).UTC().Format(time.RFC3339); got != c.want {
			t.Errorf("%s: ready at %s, want %s", c.s.Location, got, c.want)
		}
	}
}

func TestNewScheduleRefuses(t *testing.T) {
	for _, c := range []struct {
		c    Cadence
		day  int
		time string
		tz   string
	}{
		{Weekly, 0, "08:00", "UTC"}, {Weekly, 8, "08:00", "UTC"}, {Monthly, 29, "08:00", "UTC"}, {Quarterly, 0, "08:00", "UTC"},
		{"daily", 1, "08:00", "UTC"}, {Monthly, 1, "8:00", "UTC"}, {Monthly, 1, "24:00", "UTC"}, {Monthly, 1, "08:00", "Mars/Olympus"},
	} {
		if _, err := NewSchedule(c.c, c.day, c.time, c.tz); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

func TestParseThresholds(t *testing.T) {
	th, err := ParseThresholds([]byte(`{"backup_success_watch": 99.5}`))
	if err != nil || th.BackupSuccessWatch != 99.5 || th.BackupSuccessAct != DefaultThresholds.BackupSuccessAct {
		t.Fatalf("%+v %v", th, err)
	}
	if _, err := ParseThresholds([]byte(`{"backup_sucess_watch": 99.5}`)); err == nil {
		t.Fatal("unknown key accepted")
	}
	if th, err := ParseThresholds([]byte(`{}`)); err != nil || th != DefaultThresholds {
		t.Fatalf("%+v %v", th, err)
	}
	// The cloud thresholds (template 5), and their defaults.
	th, err = ParseThresholds([]byte(`{"cloud_forecast_act_pct": 110}`))
	if err != nil || th.CloudForecastActPct != 110 || th.CloudForecastWatchPct != 90 || th.CloudExposedProdWatch != 1 {
		t.Fatalf("%+v %v", th, err)
	}
}
