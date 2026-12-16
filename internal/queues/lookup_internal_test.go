package queues

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSubjectMatches(t *testing.T) {
	for _, c := range []struct {
		pattern, subject string
		want             bool
	}{
		{"orders.>", "orders.created", true},
		{"orders.>", "orders.created.eu", true},
		{"orders.>", "orders", false},
		{"orders.*", "orders.created", true},
		{"orders.*", "orders.created.eu", false},
		{"orders.*.eu", "orders.created.eu", true},
		{"orders.created", "orders.created", true},
		{"orders.created", "orders.deleted", false},
		{"*", "orders", true},
		{">", "a.b.c", true},
		{"$KV.config.>", "$KV.config.flag", true},
	} {
		if got := subjectMatches(c.pattern, c.subject); got != c.want {
			t.Errorf("%s ~ %s = %v", c.pattern, c.subject, got)
		}
	}
}

func TestCheckSubject(t *testing.T) {
	for s, ok := range map[string]bool{
		"orders.created": true, "$KV.config.flag": true, "a": true,
		"": false, " ": false, "orders.*": false, "orders.>": false, ".orders": false, "orders.": false, "orders..x": false,
		"orders x": false, "orders.ü": false, "orders\t": false,
	} {
		if got := checkSubject(s) == ""; got != ok {
			t.Errorf("%q: %v", s, got)
		}
	}
	long := make([]byte, MaxSubject+1)
	for i := range long {
		long[i] = 'a'
	}
	if checkSubject(string(long)) == "" {
		t.Error("too long")
	}
}

func TestRateWindow(t *testing.T) {
	var w rateWindow
	u := uuid.New()
	now := time.Now()
	var slots []time.Time
	for i := 0; i < 10; i++ {
		s, _, ok := w.allow(u, now.Add(time.Duration(i)*time.Second), 10)
		if !ok {
			t.Fatalf("event %d refused", i)
		}
		slots = append(slots, s)
	}
	_, wait, ok := w.allow(u, now.Add(10*time.Second), 10)
	if ok || wait != 50*time.Second {
		t.Fatalf("11th: %v %v", ok, wait)
	}
	w.undo(u, slots[9])
	if _, _, ok := w.allow(u, now.Add(10*time.Second), 10); !ok {
		t.Fatal("after undo")
	}
	if _, _, ok := w.allow(u, now.Add(61*time.Second), 10); !ok {
		t.Fatal("a minute later")
	}
}

func TestLimitPct(t *testing.T) {
	now := time.Now()
	first := now.Add(-12 * time.Hour)
	p, by := limitPct(Destination{Messages: 500, MaxMessages: 1000, Bytes: 10, MaxBytes: 100, MaxAge: 24 * time.Hour}, &first, now)
	if p == nil || *p != 50 || by != "messages" && by != "age" {
		t.Fatalf("%v %s", p, by)
	}
	p, by = limitPct(Destination{Bytes: 95, MaxBytes: 100}, nil, now)
	if p == nil || *p != 95 || by != "bytes" {
		t.Fatalf("%v %s", p, by)
	}
	if p, _ := limitPct(Destination{Messages: 5}, nil, now); p != nil {
		t.Fatal("no limit")
	}
}
