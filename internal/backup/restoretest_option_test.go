package backup_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/schedule"
)

// A restore test fires at most once a day (docs/design/restore-tests.md ›
// The job option), measured on the wall clock of the schedule's time zone,
// so that a daily test across a DST change is still daily.
func TestAtMostDaily(t *testing.T) {
	from := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		cron, tz string
		ok       bool
	}{
		{"0 4 * * *", "UTC", true},
		{"0 4 * * 0", "UTC", true},
		{"0 */6 * * *", "UTC", false},
		{"0 4,16 * * *", "UTC", false},
		{"0 4 * * *", "America/New_York", true},
		// The hour that repeats when the clocks go back: the schedule
		// fires twice at the same wall time, which is still once a day.
		{"30 2 * * *", "Europe/Berlin", true},
		{"30 1 * * *", "America/New_York", true},
		{"0 0 1 * *", "Europe/Istanbul", true},
		{"0 23 * * 1,2", "UTC", true},
		{"*/30 4 * * 0", "UTC", false},
	} {
		spec, err := schedule.Parse(c.cron, c.tz)
		if err != nil {
			t.Fatal(err)
		}
		if got := backup.AtMostDaily(spec, from); got != c.ok {
			t.Errorf("%q in %s: at most daily = %v, want %v", c.cron, c.tz, got, c.ok)
		}
	}
}

func TestRestoreTestOptionValidation(t *testing.T) {
	valid := func() *backup.RestoreTestOption {
		return &backup.RestoreTestOption{Cron: "0 4 * * 0", Timezone: "Europe/Istanbul", Databases: []string{}, MaxDurationSeconds: 21600}
	}
	if f := backup.ValidateRestoreTest("postgresql", "", valid(), 0); len(f) != 0 {
		t.Fatalf("valid option: %v", f)
	}
	if f := backup.ValidateRestoreTest("clickhouse", "", valid(), 6*time.Hour); len(f) != 0 {
		t.Fatalf("valid native option: %v", f)
	}
	img := "docker.io/library/postgres@sha256:" + strings.Repeat("ab", 32)
	o := valid()
	o.Image = &img
	if f := backup.ValidateRestoreTest("postgresql", "", o, 0); len(f) != 0 {
		t.Fatalf("an image by digest: %v", f)
	}
	for _, c := range []struct {
		name, engine, system string
		edit                 func(*backup.RestoreTestOption)
		ingestMax            time.Duration
		field, want          string
	}{
		{"a Vault job", "vault", "", nil, 0, "restore_test", "PostgreSQL and ClickHouse"},
		{"olympos-self", "postgresql", "olympos-self", nil, 0, "restore_test", "Olympos"},
		{"max duration 600", "postgresql", "", func(o *backup.RestoreTestOption) { o.MaxDurationSeconds = 600 }, 0,
			"restore_test.max_duration_seconds", "1800"},
		{"max duration 100000", "postgresql", "", func(o *backup.RestoreTestOption) { o.MaxDurationSeconds = 100000 }, 0,
			"restore_test.max_duration_seconds", "86400"},
		{"a native job over ingest.maxRunDuration", "clickhouse", "", func(o *backup.RestoreTestOption) { o.MaxDurationSeconds = 7 * 3600 },
			6 * time.Hour, "restore_test.max_duration_seconds", "ingest.maxRunDuration"},
		{"an image without a digest", "postgresql", "", func(o *backup.RestoreTestOption) { s := "postgres:17"; o.Image = &s }, 0,
			"restore_test.image", "sha256"},
		{"twice a day", "postgresql", "", func(o *backup.RestoreTestOption) { o.Cron = "0 4,16 * * *" }, 0,
			"restore_test.cron", "once a day"},
		{"an unknown time zone", "postgresql", "", func(o *backup.RestoreTestOption) { o.Timezone = "Mars/Olympus" }, 0,
			"restore_test.timezone", "time zone"},
	} {
		o := valid()
		if c.edit != nil {
			c.edit(o)
		}
		f := backup.ValidateRestoreTest(c.engine, c.system, o, c.ingestMax)
		if len(f) != 1 || !strings.Contains(f[c.field], c.want) {
			t.Errorf("%s: %v, want one error on %s with %q", c.name, f, c.field, c.want)
		}
	}
}
