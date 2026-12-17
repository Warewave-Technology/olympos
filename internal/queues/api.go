package queues

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves /queues/*. Read, scoped by cluster labels: viewer and up
// (SPEC §21.6, §21.7).
type API struct {
	DB  *store.DB
	Log *slog.Logger
	// Providers by broker, and Monitors to reach the pods: the subject
	// lookup only.
	Providers map[string]QueueProvider
	Monitors  Monitors
	// SampleRetention and HourlyRetention choose the table a time series
	// is read from (queues.sampleRetention, queues.hourlyRetention).
	SampleRetention time.Duration
	HourlyRetention time.Duration
	// Settings, when set, gives the collection settings an admin chose
	// (and is told when they change).
	Settings *Settings
	Now      func() time.Time

	lookups rateWindow
}

// Routes mounts the module under /api/v1. Every route needs read on some
// scope, like /notifications/* (docs/security-review-v0.9.md finding 8);
// each handler then checks its own scope and role.
func (a *API) Routes(r chi.Router) {
	r.Route("/queues", func(r chi.Router) {
		r.Use(httpx.RequireAny(authz.PermRead))
		a.routes(r)
	})
}

// routes are the module's routes, under /queues.
func (a *API) routes(r chi.Router) {
	r.Get("/workloads", a.listWorkloads)
	// The pages that read stored snapshots take one of the server's
	// snapshot reads first (read_bound.go); the subject lookup takes its
	// own around each read.
	r.Group(func(r chi.Router) {
		r.Use(snapshotRead)
		r.Get("/clusters", a.listClusters)
		r.Get("/clusters/{id}", a.getCluster)
		r.Get("/clusters/{id}/streams", a.listStreams)
		r.Get("/clusters/{id}/stream", a.getStream)
		r.Get("/clusters/{id}/consumers", a.listConsumers)
		r.Get("/clusters/{id}/connections", a.listConnections)
		r.Get("/clusters/{id}/accounts", a.listAccounts)
		r.Get("/clusters/{id}/subjects", a.listSubjects)
		r.Get("/clusters/{id}/history", a.history)
	})
	r.Post("/clusters/{id}/subject-lookup", a.subjectLookup)
	r.Get("/clusters/{id}/alerts", a.getClusterAlerts)
	r.Put("/clusters/{id}/alerts/{alert}", a.putOverride)
	r.Delete("/clusters/{id}/alerts/{alert}", a.deleteOverride)
	r.Get("/alert-settings", a.getAlertSettings)
	r.Put("/alert-settings/{alert}", a.putAlertSetting)
	r.Get("/collection", a.getCollection)
	r.Put("/collection", a.putCollection)
}

// Workload is a NATS workload on Settings › Queues: monitored (annotated)
// or not monitored (a candidate, never read).
type Workload struct {
	ClusterID      uuid.UUID  `json:"cluster_id"`
	ClusterName    string     `json:"cluster_name"`
	Namespace      string     `json:"namespace"`
	Kind           string     `json:"kind"`
	Name           string     `json:"name"`
	Status         string     `json:"status"` // monitored | not_monitored
	Image          string     `json:"image"`
	Replicas       int        `json:"replicas"`
	MonitorPort    int        `json:"monitor_port"`
	DisplayName    string     `json:"display_name"`
	QueueClusterID *uuid.UUID `json:"queue_cluster_id"`
	// Monitored only: the pods the agent found, and how many are ready.
	Pods      int `json:"pods"`
	PodsReady int `json:"pods_ready"`
	// Why Olympos cannot read a monitored workload (a refused or invalid
	// monitor port); empty otherwise.
	Problem string `json:"problem,omitempty"`
	// The annotation to add, for a workload that is not monitored.
	Annotation string    `json:"annotation,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// AnnotationFor is the snippet to put on a candidate.
func AnnotationFor(port int) string {
	s := "metadata:\n  annotations:\n    olympos.io/queue: nats\n"
	if port != DefaultMonitorPort && port > 0 && !ForbiddenMonitorPort(int32(port)) {
		s += "    olympos.io/queue-monitor-port: \"" + strconv.Itoa(port) + "\"\n"
	}
	return s
}

// Problem says why a monitored workload cannot be read, or "".
func Problem(port int) string {
	switch {
	case port == 0:
		return "olympos.io/queue-monitor-port is not a port number: nothing is read."
	case ForbiddenMonitorPort(int32(port)):
		return fmt.Sprintf("Port %d is a NATS client, route, leafnode, gateway or MQTT port, which Olympos never reads. Annotate the monitoring port (8222 by default).", port)
	}
	return ""
}

func (a *API) listWorkloads(w http.ResponseWriter, r *http.Request) {
	ids, err := httpx.ScopedClusters(r.Context(), a.DB, httpx.Subject(r), authz.PermRead)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	rows, err := a.DB.Query(r.Context(), `
		SELECT q.cluster_id, c.name, q.namespace, q.kind, q.name, 'monitored', q.image, q.replicas, q.monitor_port, q.display_name,
		       q.id, q.pods, q.updated_at
		FROM queue_clusters q JOIN clusters c ON c.id = q.cluster_id
		WHERE q.cluster_id = ANY($1) AND q.status = 'present' AND c.status <> 'revoked'
		UNION ALL
		SELECT q.cluster_id, c.name, q.namespace, q.kind, q.name, 'not_monitored', q.image, q.replicas, q.monitor_port, q.name,
		       NULL, '[]'::jsonb, q.updated_at
		FROM queue_candidates q JOIN clusters c ON c.id = q.cluster_id
		WHERE q.cluster_id = ANY($1) AND c.status <> 'revoked'
		ORDER BY 2, 3, 5, 4`, ids)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	out := []Workload{}
	for rows.Next() {
		var x Workload
		var pods []byte
		if err := rows.Scan(&x.ClusterID, &x.ClusterName, &x.Namespace, &x.Kind, &x.Name, &x.Status, &x.Image, &x.Replicas, &x.MonitorPort,
			&x.DisplayName, &x.QueueClusterID, &pods, &x.UpdatedAt); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		if x.Status == "monitored" {
			var ps []podJSON
			_ = json.Unmarshal(pods, &ps)
			x.Pods = len(ps)
			for _, p := range ps {
				if p.Ready {
					x.PodsReady++
				}
			}
			x.Problem = Problem(x.MonitorPort)
		} else {
			x.Annotation = AnnotationFor(x.MonitorPort)
		}
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out})
}
