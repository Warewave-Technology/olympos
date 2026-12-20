package clouds

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
)

// fakeActivityLog answers like the Activity Log: the events from..to
// (inclusive), oldest or newest first, at most max.
func fakeActivityLog(events []azure.ActivityEvent, newestFirst bool) activityLog {
	return func(_ context.Context, from, to time.Time, max int, each func(azure.ActivityEvent) error) (bool, error) {
		var in []azure.ActivityEvent
		for _, e := range events {
			if !e.At.Before(from) && !e.At.After(to) {
				in = append(in, e)
			}
		}
		sort.SliceStable(in, func(i, j int) bool {
			if newestFirst {
				return in[i].At.After(in[j].At)
			}
			return in[i].At.Before(in[j].At)
		})
		for i, e := range in {
			if i == max {
				return true, nil
			}
			if err := each(e); err != nil {
				return false, err
			}
		}
		return false, nil
	}
}

// A run that reaches the event limit reads the rest of its window in more
// passes, whichever order Azure returns the events in; when it gives up,
// it says how far from the start of the window it read every event, and
// the watermark never goes past that.
func TestReadActivity(t *testing.T) {
	from := time.Date(2026, 12, 20, 9, 45, 0, 0, time.UTC)
	to := from.Add(30 * time.Minute)
	var events []azure.ActivityEvent
	for i := 0; i < 10; i++ {
		events = append(events, azure.ActivityEvent{ID: fmt.Sprintf("e%d", i), At: from.Add(time.Duration(i+1) * time.Minute)})
	}
	ctx := context.Background()
	for _, newestFirst := range []bool{false, true} {
		read := func(max, passes int) (map[string]bool, time.Time, bool) {
			t.Helper()
			got := map[string]bool{}
			lo, hi, complete, err := readActivity(ctx, fakeActivityLog(events, newestFirst), from, to, max, passes, func(e azure.ActivityEvent) { got[e.ID] = true })
			if err != nil {
				t.Fatal(err)
			}
			// Every event outside the part not read was read.
			for _, e := range events {
				if (!e.At.After(lo) || !e.At.Before(hi)) && !got[e.ID] {
					t.Errorf("newest first %v: %s at %v not read, the part not read is %v – %v", newestFirst, e.ID, e.At, lo, hi)
				}
			}
			return got, lo, complete
		}
		// Within the limit: one pass, complete.
		if got, until, complete := read(20, 1); len(got) != 10 || !complete || !until.Equal(to) {
			t.Errorf("newest first %v, under the limit: %d events, until %v, complete %v", newestFirst, len(got), until, complete)
		}
		// Over the limit, enough passes: every event, complete.
		if got, until, complete := read(3, 5); len(got) != 10 || !complete || !until.Equal(to) {
			t.Errorf("newest first %v, in passes: %d events, until %v, complete %v", newestFirst, len(got), until, complete)
		}
		// Over the limit, too few passes: not complete, and the window is
		// read from its start only up to the last event read oldest first;
		// newest first, nothing from its start is known to be read.
		got, until, complete := read(3, 2)
		if complete || len(got) < 3 || len(got) == 10 {
			t.Errorf("newest first %v, cut: %d events, complete %v", newestFirst, len(got), complete)
		}
		want := from
		if !newestFirst {
			want = from.Add(5 * time.Minute) // e0–e2, then e2–e4: the last read is e4 at 9:50
		}
		if !until.Equal(want) {
			t.Errorf("newest first %v, cut: read until %v, want %v", newestFirst, until, want)
		}
	}

	// Events that all have one time give no order to go by: one pass, not
	// complete, read until the start.
	same := make([]azure.ActivityEvent, 5)
	for i := range same {
		same[i] = azure.ActivityEvent{ID: fmt.Sprintf("s%d", i), At: from.Add(time.Minute)}
	}
	passes := 0
	counting := func(ctx context.Context, f, tt time.Time, max int, each func(azure.ActivityEvent) error) (bool, error) {
		passes++
		return fakeActivityLog(same, false)(ctx, f, tt, max, each)
	}
	lo, hi, complete, err := readActivity(ctx, counting, from, to, 2, 5, func(azure.ActivityEvent) {})
	if err != nil || complete || !lo.Equal(from) || !hi.Equal(to) || passes != 1 {
		t.Errorf("one instant: not read %v – %v, complete %v, passes %d, %v", lo, hi, complete, passes, err)
	}
}

// The watermark a run stores: the end of its window when it read it all;
// else how far it read from the start, and never earlier than the last
// watermark.
func TestChangesWatermark(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 15, 0, 0, time.UTC)
	prev := now.Add(-15 * time.Minute)
	from := prev.Add(-ChangesOverlap)
	at := func(m int) time.Time { return from.Add(time.Duration(m) * time.Minute) }
	for _, c := range []struct {
		name               string
		until              *time.Time
		activity, resource time.Time
		want               time.Time
	}{
		{"all read", &prev, now, now, now},
		{"activity cut after the last watermark", &prev, at(40), now, at(40)},
		{"activity cut before the last watermark", &prev, at(10), now, prev},
		{"resource changes cut", &prev, now, at(35), at(35)},
		{"both cut", &prev, at(42), at(38), at(38)},
		{"first run, cut at its start", nil, from, now, from},
	} {
		if got := changesWatermark(c.until, c.activity, c.resource); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
