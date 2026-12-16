package queues

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// Collection settings (SPEC §21.4): how often each NATS cluster is read and
// how long its samples and hourly values are kept. The config file's
// queues.interval, queues.sampleRetention and queues.hourlyRetention are
// the defaults; an admin changes them in Settings › Queues, which writes
// the settings row "queues_collection". The collector, the maintenance loop
// and the read API read them through Settings.

// CollectionSettingsKey is the settings row of the collection settings.
const CollectionSettingsKey = "queues_collection"

// Bounds an admin may set.
const (
	MinInterval            = 15 * time.Second
	MaxInterval            = 5 * time.Minute
	MinSampleRetentionDays = 1
	MaxSampleRetentionDays = 30
	MaxHourlyRetentionDays = 400
)

// Collection is the collection interval and the retentions.
type Collection struct {
	Interval        time.Duration
	SampleRetention time.Duration
	HourlyRetention time.Duration
}

// collectionJSON is the settings row: only what an admin set.
type collectionJSON struct {
	IntervalSeconds     *int `json:"interval_seconds,omitempty"`
	SampleRetentionDays *int `json:"sample_retention_days,omitempty"`
	HourlyRetentionDays *int `json:"hourly_retention_days,omitempty"`
}

// settingsTTL is how long Settings keeps what it read.
const settingsTTL = 10 * time.Second

// Settings reads the collection settings, over Defaults, for a few seconds
// at a time. A nil *Settings answers the built-in defaults.
type Settings struct {
	DB       *store.DB
	Log      *slog.Logger
	Defaults Collection

	mu  sync.Mutex
	at  time.Time
	cur Collection
}

func (s *Settings) defaults() Collection {
	d := Collection{Interval: DefaultInterval, SampleRetention: DefaultSampleRetention, HourlyRetention: DefaultHourlyRetention}
	if s == nil {
		return d
	}
	if s.Defaults.Interval > 0 {
		d.Interval = s.Defaults.Interval
	}
	if s.Defaults.SampleRetention > 0 {
		d.SampleRetention = s.Defaults.SampleRetention
	}
	if s.Defaults.HourlyRetention > 0 {
		d.HourlyRetention = s.Defaults.HourlyRetention
	}
	return d
}

// Get returns the settings in force. When the row cannot be read, the
// last ones read (or the defaults) stay.
func (s *Settings) Get(ctx context.Context) Collection {
	if s == nil || s.DB == nil {
		return s.defaults()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.at.IsZero() && time.Since(s.at) < settingsTTL {
		return s.cur
	}
	c, _, err := ReadCollection(ctx, s.DB, s.defaults(), s.Log)
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("queue collection settings", "err", err)
		}
		if s.at.IsZero() {
			return s.defaults()
		}
		return s.cur
	}
	s.cur, s.at = c, time.Now()
	return c
}

// Forget drops what Get read, so that the next Get reads the row again.
func (s *Settings) Forget() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.at = time.Time{}
	s.mu.Unlock()
}

// ReadCollection reads the settings row over def; set says whether an
// admin set anything. The API checks the bounds when the row is written;
// they are checked again here, because the row may come from elsewhere (a
// restored database, a manual fix): a value out of its bounds is replaced
// by its default, with a warning on log (docs/security-review-v0.9.md
// finding 7).
func ReadCollection(ctx context.Context, q store.Querier, def Collection, log *slog.Logger) (Collection, bool, error) {
	var raw []byte
	err := q.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, CollectionSettingsKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return def, false, nil
	}
	if err != nil {
		return def, false, err
	}
	var j collectionJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return def, false, err
	}
	c := def
	var bad []string
	if v := j.IntervalSeconds; v != nil {
		if *v >= int(MinInterval/time.Second) && *v <= int(MaxInterval/time.Second) {
			c.Interval = time.Duration(*v) * time.Second
		} else {
			bad = append(bad, "interval_seconds")
		}
	}
	if v := j.SampleRetentionDays; v != nil {
		if *v >= MinSampleRetentionDays && *v <= MaxSampleRetentionDays {
			c.SampleRetention = time.Duration(*v) * 24 * time.Hour
		} else {
			bad = append(bad, "sample_retention_days")
		}
	}
	if v := j.HourlyRetentionDays; v != nil {
		if *v >= MinSampleRetentionDays && *v <= MaxHourlyRetentionDays {
			c.HourlyRetention = time.Duration(*v) * 24 * time.Hour
		} else {
			bad = append(bad, "hourly_retention_days")
		}
	}
	if c.HourlyRetention < c.SampleRetention {
		c.HourlyRetention = c.SampleRetention
	}
	if len(bad) > 0 && log != nil {
		log.Warn("queue collection settings out of bounds; using the defaults for them", "key", CollectionSettingsKey, "fields", bad)
	}
	return c, true, nil
}
