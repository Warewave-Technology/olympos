package clouds

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// CollectionSettingsKey is the settings row an admin writes in Settings ›
// Clouds, over the config file's defaults (SPEC §22.5).
const CollectionSettingsKey = "clouds_collection"

// Bounds an admin may set.
const (
	MinInventoryInterval = 5 * time.Minute
	MaxInventoryInterval = 24 * time.Hour
	MinMaxResources      = 1000
	CeilMaxResources     = 200000
	DefaultMaxResources  = 50000
	DefaultInterval      = 15 * time.Minute
	DefaultRetention     = 90 * 24 * time.Hour
	// Posture (C2): Defender, Policy, Advisor and the Olympos rules.
	MinPostureInterval     = 15 * time.Minute
	DefaultPostureInterval = time.Hour
	// Risky changes (C2): the Activity Log and resource changes.
	MinChangesInterval     = 5 * time.Minute
	DefaultChangesInterval = 15 * time.Minute
	// Cost (C3): Cost Management query, forecast and budgets.
	MinCostInterval     = time.Hour
	DefaultCostInterval = 6 * time.Hour
)

// Collection is what the collector uses.
type Collection struct {
	InventoryInterval time.Duration
	MaxResources      int
	PostureInterval   time.Duration
	ChangesInterval   time.Duration
	CostInterval      time.Duration
}

type collectionJSON struct {
	InventoryIntervalMinutes *int `json:"inventory_interval_minutes,omitempty"`
	MaxResources             *int `json:"max_resources,omitempty"`
	PostureIntervalMinutes   *int `json:"posture_interval_minutes,omitempty"`
	ChangesIntervalMinutes   *int `json:"changes_interval_minutes,omitempty"`
	CostIntervalMinutes      *int `json:"cost_interval_minutes,omitempty"`
}

// minutes reads an interval in minutes within lo..hi.
func minutes(m *int, lo, hi time.Duration) (time.Duration, bool) {
	if m == nil {
		return 0, false
	}
	iv := time.Duration(*m) * time.Minute
	return iv, iv >= lo && iv <= hi
}

// Settings reads the collection settings over Defaults, for a few seconds
// at a time.
type Settings struct {
	DB       *store.DB
	Defaults Collection

	mu  sync.Mutex
	at  time.Time
	val Collection
}

// Get returns the current settings; a value out of bounds in the database
// falls back to the default.
func (s *Settings) Get(ctx context.Context) Collection {
	d := s.Defaults
	if d.InventoryInterval == 0 {
		d.InventoryInterval = DefaultInterval
	}
	if d.MaxResources == 0 {
		d.MaxResources = DefaultMaxResources
	}
	if d.PostureInterval == 0 {
		d.PostureInterval = DefaultPostureInterval
	}
	if d.ChangesInterval == 0 {
		d.ChangesInterval = DefaultChangesInterval
	}
	if d.CostInterval == 0 {
		d.CostInterval = DefaultCostInterval
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.at) < 10*time.Second {
		return s.val
	}
	v := d
	var raw []byte
	err := s.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, CollectionSettingsKey).Scan(&raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return d
	}
	var j collectionJSON
	if len(raw) > 0 && json.Unmarshal(raw, &j) == nil {
		if m := j.InventoryIntervalMinutes; m != nil {
			if iv := time.Duration(*m) * time.Minute; iv >= MinInventoryInterval && iv <= MaxInventoryInterval {
				v.InventoryInterval = iv
			}
		}
		if m := j.MaxResources; m != nil && *m >= MinMaxResources && *m <= CeilMaxResources {
			v.MaxResources = *m
		}
		if iv, ok := minutes(j.PostureIntervalMinutes, MinPostureInterval, MaxInventoryInterval); ok {
			v.PostureInterval = iv
		}
		if iv, ok := minutes(j.ChangesIntervalMinutes, MinChangesInterval, MaxInventoryInterval); ok {
			v.ChangesInterval = iv
		}
		if iv, ok := minutes(j.CostIntervalMinutes, MinCostInterval, MaxInventoryInterval); ok {
			v.CostInterval = iv
		}
	}
	s.at, s.val = time.Now(), v
	return v
}

// Forget makes the next Get read the database.
func (s *Settings) Forget() {
	s.mu.Lock()
	s.at = time.Time{}
	s.mu.Unlock()
}
