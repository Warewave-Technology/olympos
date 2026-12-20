// Package firing lists Olympos's own alerts that fire now, for the war
// room's "Firing now" (SPEC §23.7): one Source per feature, each filtered by
// the clusters the caller (a person or a display) may read. Metrics merges
// them with the alerts firing in each cluster's Prometheus.
package firing

import (
	"context"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// Item is one firing alert.
type Item struct {
	Source      string     `json:"source"` // prometheus, queues, backups, synthetic, runtime, clouds
	Olympos     bool       `json:"olympos"`
	Name        string     `json:"name"`
	Severity    string     `json:"severity"` // critical, warning, info
	ClusterID   *uuid.UUID `json:"cluster_id"`
	ClusterName *string    `json:"cluster_name"`
	Object      string     `json:"object"`
	Since       time.Time  `json:"since"`
	Link        *string    `json:"link"`
}

// Source lists one feature's firing alerts on the given clusters.
type Source func(ctx context.Context, db store.Querier, clusters []uuid.UUID) ([]Item, error)

// Sources are Olympos's own: Queues, Backups, Synthetic and Runtime. Clouds
// adds its own when it ships (SPEC §23.7).
var Sources = map[string]Source{
	"queues":    queues,
	"backups":   backups,
	"synthetic": synthetic,
	"runtime":   runtime,
}

// Olympos reads every source; a source that fails is left out and named.
func Olympos(ctx context.Context, db store.Querier, clusters []uuid.UUID) ([]Item, []string) {
	out := []Item{}
	var failed []string
	if len(clusters) == 0 {
		return out, nil
	}
	names := make([]string, 0, len(Sources))
	for n := range Sources {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		items, err := Sources[n](ctx, db, clusters)
		if err != nil {
			failed = append(failed, n)
			continue
		}
		out = append(out, items...)
	}
	return out, failed
}

// Rank orders critical first.
func Rank(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	case "info":
		return 2
	}
	return 3
}

// Sort orders items: critical first, then the oldest.
func Sort(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if Rank(a.Severity) != Rank(b.Severity) {
			return Rank(a.Severity) < Rank(b.Severity)
		}
		return a.Since.Before(b.Since)
	})
}

func ptr[T any](v T) *T { return &v }

func queues(ctx context.Context, db store.Querier, clusters []uuid.UUID) ([]Item, error) {
	rows, err := db.Query(ctx, `
		SELECT a.title, a.severity, q.cluster_id, c.name, q.display_name, a.object, a.opened_at, q.id
		FROM queue_alerts a JOIN queue_clusters q ON q.id = a.queue_cluster_id JOIN clusters c ON c.id = q.cluster_id
		WHERE a.state = 'firing' AND q.cluster_id = ANY($1)
		ORDER BY a.opened_at LIMIT 200`, clusters)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var title, sev, cname, qname, object string
		var cid, qid uuid.UUID
		var at time.Time
		if err := rows.Scan(&title, &sev, &cid, &cname, &qname, &object, &at, &qid); err != nil {
			return nil, err
		}
		severity := map[string]string{"crit": "critical", "warn": "warning", "info": "info"}[sev]
		obj := qname
		if object != "" {
			obj += " › " + object
		}
		out = append(out, Item{Source: "queues", Olympos: true, Name: title, Severity: severity, ClusterID: ptr(cid), ClusterName: ptr(cname),
			Object: obj, Since: at, Link: ptr("/queues/" + qid.String() + "?tab=alerts")})
	}
	return out, rows.Err()
}

func synthetic(ctx context.Context, db store.Querier, clusters []uuid.UUID) ([]Item, error) {
	// A fleet alert (no cluster) is shown when one of its clusters is in
	// scope.
	rows, err := db.Query(ctx, `
		SELECT s.name, a.cluster_id, c.name, a.opened_at, s.id
		FROM synthetic_alerts a JOIN scenarios s ON s.id = a.scenario_id LEFT JOIN clusters c ON c.id = a.cluster_id
		WHERE a.state = 'firing' AND (a.cluster_id = ANY($1)
		  OR a.cluster_id IS NULL AND EXISTS (SELECT 1 FROM clusters x WHERE x.id = ANY($1) AND x.name = ANY(a.clusters)))
		ORDER BY a.opened_at LIMIT 200`, clusters)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var name string
		var cid *uuid.UUID
		var cname *string
		var at time.Time
		var sid uuid.UUID
		if err := rows.Scan(&name, &cid, &cname, &at, &sid); err != nil {
			return nil, err
		}
		sev, title := "warning", "Scenario failing"
		if cid == nil {
			sev, title = "critical", "Scenario failing on several clusters"
		}
		out = append(out, Item{Source: "synthetic", Olympos: true, Name: title, Severity: sev, ClusterID: cid, ClusterName: cname, Object: name,
			Since: at, Link: ptr("/monitoring?scenario=" + sid.String())})
	}
	return out, rows.Err()
}

func runtime(ctx context.Context, db store.Querier, clusters []uuid.UUID) ([]Item, error) {
	rows, err := db.Query(ctx, `
		SELECT i.rule, i.severity, i.cluster_id, c.name, i.namespace, i.workload_kind, i.workload_name, i.first_seen_at, i.id
		FROM runtime_incidents i JOIN clusters c ON c.id = i.cluster_id
		WHERE i.state = 'open' AND i.severity IN ('critical', 'high') AND i.cluster_id = ANY($1)
		ORDER BY i.first_seen_at LIMIT 200`, clusters)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var rule, sev, cname, ns, kind, name string
		var cid, id uuid.UUID
		var at time.Time
		if err := rows.Scan(&rule, &sev, &cid, &cname, &ns, &kind, &name, &at, &id); err != nil {
			return nil, err
		}
		severity := "warning"
		if sev == "critical" {
			severity = "critical"
		}
		obj := kind + "/" + name
		if ns != "" {
			obj = ns + "/" + name
		}
		out = append(out, Item{Source: "runtime", Olympos: true, Name: rule, Severity: severity, ClusterID: ptr(cid), ClusterName: ptr(cname),
			Object: obj, Since: at, Link: ptr("/security/runtime/incidents/" + id.String())})
	}
	return out, rows.Err()
}

func backups(ctx context.Context, db store.Querier, clusters []uuid.UUID) ([]Item, error) {
	// A job whose latest finished run failed or was missed.
	rows, err := db.Query(ctx, `
		SELECT DISTINCT ON (j.id) r.status, t.cluster_id, c.name, t.namespace, t.service, r.finished_at, j.id
		FROM backup_jobs j JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
		JOIN backup_runs r ON r.job_id = j.id
		WHERE j.enabled AND t.cluster_id = ANY($1) AND r.status IN ('succeeded', 'failed', 'missed') AND r.finished_at IS NOT NULL
		ORDER BY j.id, r.finished_at DESC`, clusters)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var status, cname, ns, svc string
		var cid, jid uuid.UUID
		var at time.Time
		if err := rows.Scan(&status, &cid, &cname, &ns, &svc, &at, &jid); err != nil {
			return nil, err
		}
		if status == "succeeded" {
			continue
		}
		name := "Backup failed"
		if status == "missed" {
			name = "Backup missed"
		}
		out = append(out, Item{Source: "backups", Olympos: true, Name: name, Severity: "warning", ClusterID: ptr(cid), ClusterName: ptr(cname),
			Object: ns + "/" + svc, Since: at, Link: ptr("/backups?tab=runs")})
	}
	return out, rows.Err()
}
