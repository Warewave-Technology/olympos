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
	c, _, err := ReadCollection(ctx, s.DB, s.defaults())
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
// admin set anything.
func ReadCollection(ctx context.Context, q store.Querier, def Collection) (Collection, bool, error) {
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
	if j.IntervalSeconds != nil {
		c.Interval = time.Duration(*j.IntervalSeconds) * time.Second
	}
	if j.SampleRetentionDays != nil {
		c.SampleRetention = time.Duration(*j.SampleRetentionDays) * 24 * time.Hour
	}
	if j.HourlyRetentionDays != nil {
		c.HourlyRetention = time.Duration(*j.HourlyRetentionDays) * 24 * time.Hour
	}
	return c, true, nil
}
