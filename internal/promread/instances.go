// Package promread reads each cluster's own Prometheus through its agent
// (SPEC §23, docs/design/metrics-prometheus.md, docs/security-model.md ›
// Metrics): the instances the agents discover and an admin's choice per
// cluster, the per-cluster HTTP/2 connection over the Prometheus tunnel, the
// guard that checks every query before it leaves the server, the isolation
// that keeps one cluster's slow Prometheus from delaying another, and the
// 15 s cache shared by every viewer. It never writes to Prometheus and never
// stores a metric.
package promread

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"sort"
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

// Instance is a Prometheus instance an agent found (SPEC §23.2).
type Instance struct {
	InstanceID          string    `json:"instance_id"`
	Kind                string    `json:"kind"` // operator | annotation
	Namespace           string    `json:"namespace"`
	Name                string    `json:"name"`
	Service             string    `json:"service"`
	Port                int       `json:"port"`
	RoutePrefix         string    `json:"route_prefix"`
	Version             string    `json:"version"`
	Retention           string    `json:"retention"`
	KubePrometheusStack bool      `json:"kube_prometheus_stack"`
	TLS                 bool      `json:"tls"`
	ReadyEndpoints      int       `json:"ready_endpoints"`
	SeenAt              time.Time `json:"seen_at"`
}

// Kinds of instance.
const (
	KindOperator   = "operator"
	KindAnnotation = "annotation"
)

// MaxInstances bounds what one report stores per cluster.
const MaxInstances = 50

var (
	idRe         = regexp.MustCompile(`^[0-9a-f]{32}$`)
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	prefixRe     = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+){0,16}$`)
)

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

// Service stores what the agents report (gateway hook) and answers which
// instance a cluster uses.
type Service struct {
	DB  *store.DB
	Log *slog.Logger
}

// Hooks installs the discovery hook.
func (s *Service) Hooks(h *gateway.Hooks) { h.PrometheusInstances = s.Ingest }

// checkInstance validates an instance the agent sent against what the
// server computes itself; ok is false for one that is dropped.
func checkInstance(cluster uuid.UUID, in *pb.PrometheusInstance) (Instance, bool) {
	if in == nil || !idRe.MatchString(in.InstanceId) || in.Kind != KindOperator && in.Kind != KindAnnotation ||
		!dnsLabel.MatchString(in.Namespace) || !dnsSubdomain.MatchString(in.Name) || !dnsLabel.MatchString(in.Service) ||
		in.Port < 0 || in.Port > 65535 || in.ReadyEndpoints < 0 || !prefixRe.MatchString(in.RoutePrefix) {
		return Instance{}, false
	}
	for _, seg := range strings.Split(in.RoutePrefix, "/") {
		if seg == "." || seg == ".." {
			return Instance{}, false
		}
	}
	if in.InstanceId != targetid.PrometheusID(cluster.String(), in.Kind, in.Namespace, in.Name) {
		return Instance{}, false
	}
	return Instance{
		InstanceID: in.InstanceId, Kind: in.Kind, Namespace: in.Namespace, Name: in.Name, Service: in.Service,
		Port: int(in.Port), RoutePrefix: in.RoutePrefix, Version: text(in.Version, 64), Retention: text(in.Retention, 64),
		KubePrometheusStack: in.KubePrometheusStack, TLS: in.Tls, ReadyEndpoints: int(min(in.ReadyEndpoints, 1000)),
	}, true
}

// Ingest replaces a cluster's instances with the agent's report. An
// instance whose ID the server does not compute itself is dropped.
func (s *Service) Ingest(ctx context.Context, cluster uuid.UUID, r *pb.PrometheusInstances) error {
	var keep []Instance
	for _, in := range r.GetInstances() {
		i, ok := checkInstance(cluster, in)
		if !ok {
			if s.Log != nil {
				s.Log.Warn("prometheus instance dropped: invalid or ID mismatch", "cluster_id", cluster)
			}
			continue
		}
		if len(keep) == MaxInstances {
			break
		}
		keep = append(keep, i)
	}
	return pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM prometheus_instances WHERE cluster_id = $1`, cluster); err != nil {
			return err
		}
		for _, i := range keep {
			if _, err := tx.Exec(ctx, `
				INSERT INTO prometheus_instances (cluster_id, instance_id, kind, namespace, name, service, port, route_prefix,
				  version, retention, kube_prometheus_stack, tls, ready_endpoints)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
				ON CONFLICT DO NOTHING`, cluster, i.InstanceID, i.Kind, i.Namespace, i.Name, i.Service, i.Port, i.RoutePrefix,
				i.Version, i.Retention, i.KubePrometheusStack, i.TLS, i.ReadyEndpoints); err != nil {
				return err
			}
		}
		return nil
	})
}

// Choice is how a cluster's instance was chosen.
type Choice string

// Choices.
const (
	ChoiceAdmin     Choice = "admin"
	ChoiceAutomatic Choice = "automatic"
	ChoiceNone      Choice = "none"
)

// Problems: why a cluster has no usable Prometheus.
const (
	ProblemNoInstance      = "no_instance"
	ProblemSeveral         = "several_instances"
	ProblemAnnotationOnly  = "annotation_only"
	ProblemChosenGone      = "chosen_gone"
	ProblemTLS             = "tls"
	ProblemNoReadyEndpoint = "no_ready_endpoint"
	ProblemAgentTooOld     = "agent_too_old"
	ProblemAgentOffline    = "agent_offline"
)

// Setting is an admin's choice: Set false means none was made (the
// automatic one applies); InstanceID "" with Set means "no Prometheus".
type Setting struct {
	Set        bool
	InstanceID string
	ChosenBy   *uuid.UUID
}

// Choose picks a cluster's instance (SPEC §23.2): an admin's choice, else
// the only operator instance, else the only kube-prometheus-stack one. An
// instance found only through the annotation is never picked
// automatically. It returns the instance (nil for none), how it was chosen
// and, for none, why.
func Choose(insts []Instance, set Setting) (*Instance, Choice, string) {
	if set.Set {
		if set.InstanceID == "" {
			return nil, ChoiceNone, ""
		}
		for i := range insts {
			if insts[i].InstanceID == set.InstanceID {
				return &insts[i], ChoiceAdmin, ""
			}
		}
		return nil, ChoiceAdmin, ProblemChosenGone
	}
	var ops, kps []*Instance
	for i := range insts {
		if insts[i].Kind != KindOperator {
			continue
		}
		ops = append(ops, &insts[i])
		if insts[i].KubePrometheusStack {
			kps = append(kps, &insts[i])
		}
	}
	switch {
	case len(ops) == 1:
		return ops[0], ChoiceAutomatic, ""
	case len(kps) == 1:
		return kps[0], ChoiceAutomatic, ""
	case len(ops) > 1:
		return nil, ChoiceAutomatic, ProblemSeveral
	case len(insts) > 0:
		return nil, ChoiceAutomatic, ProblemAnnotationOnly
	}
	return nil, ChoiceAutomatic, ProblemNoInstance
}

// ClusterInstances is one cluster on Settings › Clusters & agents.
type ClusterInstances struct {
	ClusterID     uuid.UUID  `json:"cluster_id"`
	ClusterName   string     `json:"cluster_name"`
	AgentSupports bool       `json:"agent_supports"`
	Instances     []Instance `json:"instances"`
	InUse         *string    `json:"in_use"`
	Choice        Choice     `json:"choice"`
	ChosenBy      *string    `json:"chosen_by"`
	Usable        bool       `json:"usable"`
	Problem       *string    `json:"problem"`
	// instance is the one in use, for the reader.
	instance *Instance
}

// Agents is what promread asks the gateway about an agent.
type Agents interface {
	Capabilities(clusterID uuid.UUID) (*pb.Capabilities, bool)
}

// Load reads the instances and choices of the given clusters (all when
// clusters is nil) and decides which instance each uses.
func (s *Service) Load(ctx context.Context, agents Agents, clusters []uuid.UUID) ([]ClusterInstances, error) {
	rows, err := s.DB.Query(ctx, `
		SELECT c.id, c.name, ms.cluster_id IS NOT NULL, COALESCE(ms.instance_id, ''), NULLIF(p.display_name_snapshot, '')
		FROM clusters c
		LEFT JOIN metrics_cluster_settings ms ON ms.cluster_id = c.id
		LEFT JOIN principals p ON p.id = ms.chosen_by
		WHERE c.status <> 'revoked' AND ($1::uuid[] IS NULL OR c.id = ANY($1))
		ORDER BY c.name`, clusters)
	if err != nil {
		return nil, err
	}
	var out []ClusterInstances
	sets := map[uuid.UUID]Setting{}
	idx := map[uuid.UUID]int{}
	for rows.Next() {
		var ci ClusterInstances
		var set Setting
		var by *string
		if err := rows.Scan(&ci.ClusterID, &ci.ClusterName, &set.Set, &set.InstanceID, &by); err != nil {
			rows.Close()
			return nil, err
		}
		ci.ChosenBy, ci.Instances = by, []Instance{}
		sets[ci.ClusterID] = set
		idx[ci.ClusterID] = len(out)
		out = append(out, ci)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.DB.Query(ctx, `
		SELECT cluster_id, instance_id, kind, namespace, name, service, port, route_prefix, version, retention,
		       kube_prometheus_stack, tls, ready_endpoints, seen_at
		FROM prometheus_instances WHERE $1::uuid[] IS NULL OR cluster_id = ANY($1)
		ORDER BY namespace, name`, clusters)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid uuid.UUID
		var i Instance
		if err := rows.Scan(&cid, &i.InstanceID, &i.Kind, &i.Namespace, &i.Name, &i.Service, &i.Port, &i.RoutePrefix, &i.Version,
			&i.Retention, &i.KubePrometheusStack, &i.TLS, &i.ReadyEndpoints, &i.SeenAt); err != nil {
			return nil, err
		}
		if k, ok := idx[cid]; ok {
			out[k].Instances = append(out[k].Instances, i)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for k := range out {
		ci := &out[k]
		sort.SliceStable(ci.Instances, func(a, b int) bool { return ci.Instances[a].Kind < ci.Instances[b].Kind })
		inst, choice, problem := Choose(ci.Instances, sets[ci.ClusterID])
		ci.Choice = choice
		if set := sets[ci.ClusterID]; !set.Set {
			ci.ChosenBy = nil
		}
		caps, online := (*pb.Capabilities)(nil), false
		if agents != nil {
			caps, online = agents.Capabilities(ci.ClusterID)
		}
		ci.AgentSupports = online && caps.GetPrometheus()
		if inst != nil {
			id := inst.InstanceID
			ci.InUse, ci.instance = &id, inst
			switch {
			case inst.TLS:
				problem = ProblemTLS
			case inst.ReadyEndpoints == 0:
				problem = ProblemNoReadyEndpoint
			case !online:
				problem = ProblemAgentOffline
			case !caps.GetPrometheus():
				problem = ProblemAgentTooOld
			}
		} else if problem != "" && online && !caps.GetPrometheus() {
			// An agent without the Prometheus capability never reports
			// instances, so none stored says nothing about the cluster.
			problem = ProblemAgentTooOld
		}
		ci.Usable = inst != nil && problem == ""
		if problem != "" {
			p := problem
			ci.Problem = &p
		}
	}
	return out, nil
}

// ErrNoPrometheus: the cluster has no usable Prometheus.
var ErrNoPrometheus = errors.New("no usable Prometheus")

// Using returns the instance a cluster uses, or ErrNoPrometheus with the
// reason.
func (s *Service) Using(ctx context.Context, agents Agents, cluster uuid.UUID) (Instance, string, error) {
	all, err := s.Load(ctx, agents, []uuid.UUID{cluster})
	if err != nil {
		return Instance{}, "", err
	}
	if len(all) == 0 {
		return Instance{}, ProblemNoInstance, ErrNoPrometheus
	}
	ci := all[0]
	if !ci.Usable {
		p := ProblemNoInstance
		if ci.Problem != nil {
			p = *ci.Problem
		}
		return Instance{}, p, ErrNoPrometheus
	}
	return *ci.instance, "", nil
}
