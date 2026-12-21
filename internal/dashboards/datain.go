package dashboards

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// DataInterval is how often a cluster's dashboards are checked, and
// DataRetry how often the leader looks for checks that are due: a cluster
// skipped because it could not be read (its agent had not connected yet
// after a restart) is tried again within it (v0.11.0-rc.1 lab test).
const (
	DataInterval = 24 * time.Hour
	DataRetry    = time.Minute
)

// DataInJob checks, once a day per cluster and dashboard, which of the
// dashboard's metric names the cluster's Prometheus has: one
// label/__name__/values query with match[]={__name__=~"<names>"} (SPEC
// §23.5). Names only; nothing else is kept.
type DataInJob struct {
	DB        *store.DB
	Log       *slog.Logger
	Set       *Set
	Reader    Querier
	Instances *promread.Service
	Agents    promread.Agents
	Now       func() time.Time

	mu sync.Mutex
	// skipped is why each cluster was last skipped, so that a skip is
	// logged once per reason, not every minute.
	skipped map[uuid.UUID]string
}

// Run runs Check every DataRetry on the leader.
func (j *DataInJob) Run(ctx context.Context) {
	schedule.RunLeader(ctx, j.DB, schedule.LockMetricsDataIn, DataRetry, j.Log.With("loop", "metrics-data-in"), j.Check)
}

// skip logs that a cluster's check was skipped, when its reason changed;
// reason "" means it was checked.
func (j *DataInJob) skip(cluster uuid.UUID, name, reason string) {
	j.mu.Lock()
	if j.skipped == nil {
		j.skipped = map[uuid.UUID]string{}
	}
	before := j.skipped[cluster]
	if reason == "" {
		delete(j.skipped, cluster)
	} else {
		j.skipped[cluster] = reason
	}
	j.mu.Unlock()
	if reason != "" && reason != before {
		j.Log.Info("metrics data-in check skipped; tried again within a minute", "cluster_id", cluster, "cluster", name, "reason", reason)
	}
}

func (j *DataInJob) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

// Check runs the checks that are due. A cluster that cannot be read now is
// tried again at the next tick, a minute later.
func (j *DataInJob) Check(ctx context.Context) error {
	insts, err := j.Instances.Load(ctx, j.Agents, nil)
	if err != nil {
		return err
	}
	due := map[uuid.UUID]map[string]time.Time{}
	rows, err := j.DB.Query(ctx, `SELECT cluster_id, dashboard_id, checked_at FROM metrics_dashboard_data`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var c uuid.UUID
		var d string
		var at time.Time
		if err := rows.Scan(&c, &d, &at); err != nil {
			rows.Close()
			return err
		}
		if due[c] == nil {
			due[c] = map[string]time.Time{}
		}
		due[c][d] = at
	}
	rows.Close()
	now := j.now()
	for _, ci := range insts {
		var pending []*Dashboard
		for _, d := range j.Set.All() {
			if d.Layout != "grid" {
				continue
			}
			if at, ok := due[ci.ClusterID][d.ID]; ok && now.Sub(at) < DataInterval {
				continue
			}
			pending = append(pending, d)
		}
		if len(pending) == 0 {
			continue
		}
		if !ci.Usable {
			reason := promread.ProblemNoInstance
			if ci.Problem != nil {
				reason = *ci.Problem
			}
			j.skip(ci.ClusterID, ci.ClusterName, reason)
			continue
		}
		reason := ""
		for _, d := range pending {
			found, err := j.check(ctx, ci.ClusterID, d)
			if err != nil {
				reason = err.Error()
				if u, ok := promread.AsUnavailable(err); ok {
					reason = u.Reason
				}
				break // the next tick tries this cluster again
			}
			if err := j.store(ctx, ci.ClusterID, d, found); err != nil {
				return err
			}
		}
		j.skip(ci.ClusterID, ci.ClusterName, reason)
	}
	return nil
}

func (j *DataInJob) check(ctx context.Context, cluster uuid.UUID, d *Dashboard) (map[string]bool, error) {
	names := d.Metrics()
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = regexp.QuoteMeta(n)
	}
	now := j.now()
	ans, err := j.Reader.Do(ctx, promread.Query{Cluster: cluster, Principal: "system:data-in", Endpoint: promread.EPLabelValues,
		Label: "__name__", Match: []string{`{__name__=~"` + strings.Join(quoted, "|") + `"}`}, Start: now.Add(-time.Hour), End: now})
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	for _, v := range ans.Values {
		found[v] = true
	}
	return found, nil
}

func (j *DataInJob) store(ctx context.Context, cluster uuid.UUID, d *Dashboard, found map[string]bool) error {
	var f, m []string
	for _, n := range d.Metrics() {
		if found[n] {
			f = append(f, n)
		} else {
			m = append(m, n)
		}
	}
	_, err := j.DB.Exec(ctx, `
		INSERT INTO metrics_dashboard_data (cluster_id, dashboard_id, checked_at, found, missing) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (cluster_id, dashboard_id) DO UPDATE SET checked_at = EXCLUDED.checked_at, found = EXCLUDED.found,
		  missing = EXCLUDED.missing`, cluster, d.ID, j.now(), nonNil(f), nonNil(m))
	return err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
