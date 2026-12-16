// Package queues is the server side of Queues (SPEC §21,
// docs/design/queues-nats.md): what the agents discover (NATS workloads,
// candidates and the pod address index) and Settings › Queues (Q1); the
// broker-neutral QueueProvider model, the collector, its storage, the
// hourly rollup and retention (Q2). The NATS provider is
// internal/queues/nats. Screens, diagnoses and alerts follow in Q3–Q4.
package queues

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/gateway"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

// Bounds on what one agent can make the server store (the agent's own
// bounds, so an honest agent never meets them).
const (
	MaxWorkloads       = 500
	MaxPods            = 256
	MaxPodAddresses    = 50000
	maxImage           = 255
	maxDisplayName     = 253
	DefaultMonitorPort = 8222
)

// ForbiddenMonitorPort reports NATS's default client (4222), route (6222),
// leafnode (7422) and gateway (7222) ports and the default MQTT ports (1883,
// 8883), which Olympos never reads (the agent refuses them too).
func ForbiddenMonitorPort(p int32) bool {
	switch p {
	case 4222, 6222, 7422, 7222, 1883, 8883:
		return true
	}
	return false
}

// Service ingests the agents' Queues reports.
type Service struct {
	DB  *store.DB
	Log *slog.Logger
	Now func() time.Time
}

// Hooks installs the Queues report hooks.
func (s *Service) Hooks(h *gateway.Hooks) {
	h.QueueWorkloads = s.Workloads
	h.PodAddresses = s.PodAddresses
}

var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	queueIDRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

func validKind(k string) bool { return k == "StatefulSet" || k == "Deployment" }

// text keeps printable UTF-8 of at most n bytes, else "".
func text(s string, n int) string {
	if len(s) > n || !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

type podJSON struct {
	Name      string     `json:"name"`
	Ready     bool       `json:"ready"`
	StartedAt *time.Time `json:"started_at"`
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Workloads replaces what the server holds of a cluster's NATS workloads
// and candidates. An annotated workload whose id is not the one the server
// computes for it is dropped: the id goes back to the agent in
// OpenQueueMonitor. A workload no longer reported is kept as gone. When no
// annotated workload is left, the pod address index goes too.
func (s *Service) Workloads(ctx context.Context, clusterID uuid.UUID, rep *pb.QueueWorkloads) error {
	now := s.now()
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		ids, cands := []string{}, []string{}
		for i, w := range rep.GetWorkloads() {
			if i == MaxWorkloads {
				s.Log.Warn("queue workloads over the limit", "cluster_id", clusterID, "max", MaxWorkloads)
				break
			}
			if !dnsLabel.MatchString(w.GetNamespace()) || !dnsSubdomain.MatchString(w.GetName()) || !validKind(w.GetKind()) ||
				w.GetMonitorPort() < 0 || w.GetMonitorPort() > 65535 || w.GetReplicas() < 0 {
				s.Log.Warn("queue workload dropped: malformed", "cluster_id", clusterID)
				continue
			}
			image := text(w.GetImage(), maxImage)
			if !w.GetAnnotated() {
				key := w.Namespace + "/" + w.Kind + "/" + w.Name
				cands = append(cands, key)
				if _, err := tx.Exec(ctx, `INSERT INTO queue_candidates (cluster_id, namespace, kind, name, image, replicas, monitor_port, first_seen_at, updated_at)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8)
					ON CONFLICT (cluster_id, namespace, kind, name) DO UPDATE SET image = EXCLUDED.image, replicas = EXCLUDED.replicas,
					  monitor_port = EXCLUDED.monitor_port, updated_at = EXCLUDED.updated_at`,
					clusterID, w.Namespace, w.Kind, w.Name, image, w.Replicas, w.MonitorPort, now); err != nil {
					return err
				}
				continue
			}
			if !queueIDRe.MatchString(w.GetQueueId()) || w.QueueId != targetid.QueueID(clusterID.String(), w.Namespace, w.Kind, w.Name) {
				s.Log.Warn("queue workload dropped: id does not match", "cluster_id", clusterID, "namespace", w.Namespace, "name", w.Name)
				continue
			}
			display := text(strings.TrimSpace(w.GetDisplayName()), maxDisplayName)
			if display == "" {
				display = w.Name
			}
			pods := []podJSON{}
			for _, p := range w.GetPods() {
				if len(pods) == MaxPods {
					break
				}
				if !dnsSubdomain.MatchString(p.GetName()) {
					continue
				}
				pj := podJSON{Name: p.Name, Ready: p.Ready}
				if p.StartedUnix > 0 {
					t := time.Unix(p.StartedUnix, 0).UTC()
					pj.StartedAt = &t
				}
				pods = append(pods, pj)
			}
			pj, err := json.Marshal(pods)
			if err != nil {
				return err
			}
			ids = append(ids, w.QueueId)
			if _, err := tx.Exec(ctx, `INSERT INTO queue_clusters (cluster_id, queue_id, namespace, kind, name, display_name, image, replicas,
					monitor_port, pods, status, first_seen_at, updated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'present',$11,$11)
				ON CONFLICT (cluster_id, queue_id) DO UPDATE SET display_name = EXCLUDED.display_name, image = EXCLUDED.image,
				  replicas = EXCLUDED.replicas, monitor_port = EXCLUDED.monitor_port, pods = EXCLUDED.pods, status = 'present',
				  gone_at = NULL, updated_at = EXCLUDED.updated_at`,
				clusterID, w.QueueId, w.Namespace, w.Kind, w.Name, display, image, w.Replicas, w.MonitorPort, pj, now); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE queue_clusters SET status = 'gone', gone_at = $3, updated_at = $3
			WHERE cluster_id = $1 AND status = 'present' AND NOT (queue_id = ANY($2))`, clusterID, ids, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM queue_candidates WHERE cluster_id = $1 AND NOT ((namespace || '/' || kind || '/' || name) = ANY($2))`,
			clusterID, cands); err != nil {
			return err
		}
		if len(ids) == 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM queue_pod_addresses WHERE cluster_id = $1`, clusterID); err != nil {
				return err
			}
		}
		return nil
	})
}

// PodAddresses replaces the cluster's pod address index. It is kept only
// while the cluster has an annotated NATS workload (SPEC §21.2): otherwise
// whatever the agent sends is dropped and what the server held is deleted.
func (s *Service) PodAddresses(ctx context.Context, clusterID uuid.UUID, rep *pb.PodAddresses) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var monitored bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM queue_clusters WHERE cluster_id = $1 AND status = 'present')`,
			clusterID).Scan(&monitored); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM queue_pod_addresses WHERE cluster_id = $1`, clusterID); err != nil {
			return err
		}
		if !monitored {
			if n := len(rep.GetAddresses()); n > 0 {
				s.Log.Warn("pod addresses dropped: no annotated NATS workload", "cluster_id", clusterID, "addresses", n)
			}
			return nil
		}
		seen := map[netip.Addr]bool{}
		rows := [][]any{}
		for _, a := range rep.GetAddresses() {
			if len(rows) == MaxPodAddresses {
				s.Log.Warn("pod addresses over the limit", "cluster_id", clusterID, "max", MaxPodAddresses)
				break
			}
			ip, err := netip.ParseAddr(a.GetIp())
			if err != nil || ip.Zone() != "" || seen[ip] || !dnsLabel.MatchString(a.GetNamespace()) || !dnsSubdomain.MatchString(a.GetPod()) {
				continue
			}
			kind, name := text(a.GetOwnerKind(), 63), text(a.GetOwnerName(), 253)
			if kind == "" || name == "" {
				continue
			}
			seen[ip] = true
			rows = append(rows, []any{clusterID, ip, a.Namespace, a.Pod, kind, name})
		}
		if len(rows) == 0 {
			return nil
		}
		n, err := tx.CopyFrom(ctx, pgx.Identifier{"queue_pod_addresses"},
			[]string{"cluster_id", "ip", "namespace", "pod", "owner_kind", "owner_name"}, pgx.CopyFromRows(rows))
		if err != nil {
			return fmt.Errorf("pod addresses: %w", err)
		}
		if int(n) != len(rows) {
			return fmt.Errorf("pod addresses: copied %d of %d", n, len(rows))
		}
		return nil
	})
}
