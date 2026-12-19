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
)

// Collection is what the collector uses.
type Collection struct {
	InventoryInterval time.Duration
	MaxResources      int
}

type collectionJSON struct {
	InventoryIntervalMinutes *int `json:"inventory_interval_minutes,omitempty"`
	MaxResources             *int `json:"max_resources,omitempty"`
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
