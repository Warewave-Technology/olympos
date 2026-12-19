package clouds

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Collector limits (SPEC §22.5).
const (
	// Parallel subscriptions read at once.
	Parallel = 4
	// RunTimeout bounds one subscription's inventory run.
	RunTimeout = 10 * time.Minute
	// FailuresToAlert: cloud.collection_failed after this many failed runs
	// in a row.
	FailuresToAlert = 3
	// versionsTTL: AKS versions are read once a day per location.
	versionsTTL = 24 * time.Hour
	tick        = time.Minute
)

// Collector reads the inventory of each monitored subscription.
type Collector struct {
	*Service

	vmu      sync.Mutex
	versions map[string]versionsEntry // location → supported versions
}

type versionsEntry struct {
	at  time.Time
	val map[string][]string
}

// Run is the leader loop: due subscriptions every minute, and the
// connection check every 24 h.
func (c *Collector) Run(ctx context.Context) {
	schedule.RunLeader(ctx, c.DB, schedule.LockCloudsInventory, tick, c.Log, c.Tick)
}

// RunCheck is the leader loop of the daily connection check.
func (c *Collector) RunCheck(ctx context.Context) {
	schedule.RunLeader(ctx, c.DB, schedule.LockCloudsCheck, time.Hour, c.Log, func(ctx context.Context) error {
		conn, err := LoadConnection(ctx, c.DB)
		if err == ErrNotConnected {
			return nil
		}
		if err != nil {
			return err
		}
		if conn.LastCheckAt != nil && time.Since(*conn.LastCheckAt) < CheckInterval {
			return nil
		}
		if err := c.Check(ctx); err != nil && err != ErrCheckRunning {
			c.Log.Warn("clouds connection check", "err", err)
		}
		return nil
	})
}

type due struct {
	id  uuid.UUID
	sub string
}

// Tick runs the subscriptions that are due, the longest due first, at most
// Parallel at once, and waits for them.
func (c *Collector) Tick(ctx context.Context) error {
	conn, err := LoadConnection(ctx, c.DB)
	if err == ErrNotConnected {
		return nil
	}
	if err != nil {
		return err
	}
	if conn.ObjectID == "" {
		return nil // the connection check has not had a token yet
	}
	set := c.Settings.Get(ctx)
	rows, err := c.DB.Query(ctx, `SELECT id, subscription_id FROM cloud_subscriptions
		WHERE connection_id = $1 AND monitored AND gone_at IS NULL
		  AND (last_inventory_at IS NULL OR last_inventory_at < now() - make_interval(secs => $2))
		ORDER BY last_inventory_at NULLS FIRST`, conn.ID, set.InventoryInterval.Seconds())
	if err != nil {
		return err
	}
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.sub); err != nil {
			rows.Close()
			return err
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	sem := make(chan struct{}, Parallel)
	var wg sync.WaitGroup
	for _, d := range list {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Add(1)
		go func(d due) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := c.Collect(ctx, conn, d.id, d.sub, set.MaxResources); err != nil {
				c.Log.Warn("clouds inventory", "subscription", d.sub, "err", err)
			}
		}(d)
	}
	wg.Wait()
	return nil
}

// Collect runs one inventory of a subscription and records it.
func (c *Collector) Collect(ctx context.Context, conn Connection, id uuid.UUID, subID string, max int) (err error) {
	ctx, cancel := context.WithTimeout(ctx, RunTimeout)
	defer cancel()
	var runID uuid.UUID
	var start time.Time
	if err := c.DB.QueryRow(ctx, `INSERT INTO cloud_inventory_runs (subscription_id) VALUES ($1) RETURNING id, started_at`, id).Scan(&runID, &start); err != nil {
		return err
	}
	res := runResult{counts: map[string]int{}}
	defer func() {
		if p := recover(); p != nil {
			c.Log.Error("clouds inventory panic", "subscription", subID, "panic", p, "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", p)
		}
		if ferr := c.finish(context.WithoutCancel(ctx), id, subID, runID, start, res, err); ferr != nil && err == nil {
			err = ferr
		}
	}()
	cl, err := c.client(ctx, conn)
	if err != nil {
		return err
	}
	r := &azure.Reader{C: cl}
	truncated, err := r.Inventory(ctx, subID, max, func(page []azure.Resource) error {
		c.endOfSupport(ctx, r, subID, page)
		return c.upsert(ctx, id, start, page, &res)
	})
	res.truncated = truncated
	return err
}

type runResult struct {
	resources, added, changed, removed int
	counts                             map[string]int
	truncated                          bool
}

// endOfSupport marks each AKS cluster's version from its location's
// supported versions, read once a day; nil when they cannot be read.
func (c *Collector) endOfSupport(ctx context.Context, r *azure.Reader, subID string, page []azure.Resource) {
	for i := range page {
		a := page[i].AKS
		if a == nil || page[i].Location == "" {
			continue
		}
		loc := strings.ToLower(page[i].Location)
		c.vmu.Lock()
		if c.versions == nil {
			c.versions = map[string]versionsEntry{}
		}
		e, ok := c.versions[loc]
		c.vmu.Unlock()
		if !ok || time.Since(e.at) > versionsTTL {
			v, err := r.KubernetesVersions(ctx, subID, loc)
			if err != nil {
				c.Log.Info("clouds: AKS versions not read", "location", loc, "err", err)
				continue
			}
			e = versionsEntry{at: time.Now(), val: v}
			c.vmu.Lock()
			c.versions[loc] = e
			c.vmu.Unlock()
		}
		past := azure.PastEndOfSupport(a.Version, a.SupportPlan, e.val)
		a.PastEndOfSupport = &past
	}
}

// upsert writes one page: new resources are added, changed ones (another
// hash) get changed_at, all get last_seen_at = the run's start.
func (c *Collector) upsert(ctx context.Context, id uuid.UUID, start time.Time, page []azure.Resource, res *runResult) error {
	if len(page) == 0 {
		return nil
	}
	return store.Tx(ctx, c.DB, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for _, x := range page {
			tags := x.Tags
			if tags == nil {
				tags = map[string]string{}
			}
			tb, _ := json.Marshal(tags)
			var props []byte
			if x.AKS != nil {
				props, _ = json.Marshal(x.AKS)
			}
			h := sha256.New()
			for _, s := range []string{x.Type, x.Name, x.ResourceGroup, x.Location, x.Kind, x.SKU, string(tb), string(props)} {
				h.Write([]byte(s))
				h.Write([]byte{0})
			}
			b.Queue(`INSERT INTO cloud_resources AS r (subscription_id, resource_id, type, name, resource_group, location, kind, sku, tags, props,
				  hash, first_seen_at, last_seen_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
				ON CONFLICT (subscription_id, resource_id) DO UPDATE SET type = EXCLUDED.type, name = EXCLUDED.name,
				  resource_group = EXCLUDED.resource_group, location = EXCLUDED.location, kind = EXCLUDED.kind, sku = EXCLUDED.sku,
				  tags = EXCLUDED.tags, props = EXCLUDED.props, hash = EXCLUDED.hash, last_seen_at = EXCLUDED.last_seen_at,
				  changed_at = CASE WHEN r.hash <> EXCLUDED.hash AND r.deleted_at IS NULL THEN now() ELSE r.changed_at END,
				  first_seen_at = CASE WHEN r.deleted_at IS NOT NULL THEN EXCLUDED.first_seen_at ELSE r.first_seen_at END,
				  deleted_at = NULL
				RETURNING (r.first_seen_at = $12) AS added, (r.changed_at IS NOT NULL AND r.changed_at >= $12 AND r.first_seen_at < $12) AS changed`,
				id, x.ID, x.Type, x.Name, x.ResourceGroup, x.Location, x.Kind, x.SKU, tb, props, h.Sum(nil), start)
		}
		br := tx.SendBatch(ctx, b)
		for _, x := range page {
			var added, changed bool
			if err := br.QueryRow().Scan(&added, &changed); err != nil {
				br.Close()
				return err
			}
			res.resources++
			res.counts[x.Type]++
			switch {
			case added:
				res.added++
			case changed:
				res.changed++
			}
		}
		return br.Close()
	})
}

// finish records the run. A complete run marks what it did not see as
// deleted; a cut or failed one removes nothing.
func (c *Collector) finish(ctx context.Context, id uuid.UUID, subID string, runID uuid.UUID, start time.Time, res runResult, runErr error) error {
	status := "ok"
	msg := ""
	switch {
	case runErr != nil:
		status, msg = "failed", trimErr(runErr)
		if res.resources > 0 {
			status = "partial"
		}
	case res.truncated:
		status, msg = "partial", fmt.Sprintf("Partly collected: more than %d resources", res.resources)
	}
	return store.Tx(ctx, c.DB, func(tx pgx.Tx) error {
		if status == "ok" {
			tag, err := tx.Exec(ctx, `UPDATE cloud_resources SET deleted_at = now()
				WHERE subscription_id = $1 AND deleted_at IS NULL AND last_seen_at < $2`, id, start)
			if err != nil {
				return err
			}
			res.removed = int(tag.RowsAffected())
		}
		counts, _ := json.Marshal(sortedCounts(res.counts))
		if _, err := tx.Exec(ctx, `UPDATE cloud_inventory_runs SET finished_at = now(), status = $2, error = $3, resources = $4,
			added = $5, changed = $6, removed = $7, counts = $8 WHERE id = $1`,
			runID, status, msg, res.resources, res.added, res.changed, res.removed, counts); err != nil {
			return err
		}
		var failures int
		var name string
		if err := tx.QueryRow(ctx, `UPDATE cloud_subscriptions SET last_inventory_at = now(), last_inventory_status = $2,
			last_inventory_error = $3, failures = CASE WHEN $2 = 'failed' THEN failures + 1 ELSE 0 END
			WHERE id = $1 RETURNING failures, name`, id, status, msg).Scan(&failures, &name); err != nil {
			return err
		}
		if status == "failed" && failures == FailuresToAlert {
			return notify.Emit(ctx, tx, notify.Event{
				Type:   notify.CloudCollectionFailed,
				Key:    fmt.Sprintf("%s:%s:%s", notify.CloudCollectionFailed, id, runID),
				Title:  fmt.Sprintf("Inventory failed %d times in a row · %s", failures, name),
				Link:   "/clouds/azure/" + subID,
				Fields: map[string]string{"Subscription": name, "ID": subID},
			})
		}
		return nil
	})
}

func sortedCounts(m map[string]int) map[string]int {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]int, len(m))
	for _, k := range keys {
		out[k] = m[k]
	}
	return out
}
