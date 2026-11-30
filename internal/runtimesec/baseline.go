package runtimesec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The process baseline (docs/design/runtime-security.md › Process
// baseline): the agent sends each new (program, parent program) pair of a
// workload once. While a workload learns, pairs are learned; after that, a
// new pair opens a "New process (baseline)" incident (Medium) and is added,
// so that it fires once.

// BaselineRule is the incident rule of a new pair.
const BaselineRule = "New process (baseline)"

// RelearnFor is how long a workload relearns after its image digest changed.
const RelearnFor = 24 * time.Hour

const maxBaselinePairs = 5000

// Baseline stores one BaselineDelta.
func (s *Service) Baseline(ctx context.Context, clusterID uuid.UUID, d *pb.BaselineDelta) error {
	if len(d.GetPairs()) > maxBaselinePairs {
		return errors.New("baseline delta with more than 5000 pairs")
	}
	lim := s.budgets()
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		var cluster string
		var learnDays int
		if err := tx.QueryRow(ctx, `SELECT name, runtime_baseline_learn_days FROM clusters WHERE id = $1`, clusterID).Scan(&cluster, &learnDays); err != nil {
			return err
		}
		xs, err := activeExceptions(ctx, tx, clusterID, s.clock())
		if err != nil {
			return err
		}
		hits := map[uuid.UUID]int64{}
		var overBudget, held int
		for i, p := range d.GetPairs() {
			// A pair counts on the cluster's events budget.
			if !lim.events.take(clusterID, s.clock()) {
				overBudget++
				continue
			}
			if err := s.pair(ctx, tx, clusterID, cluster, learnDays, xs, hits, p, i, &held); err != nil {
				return err
			}
		}
		s.overBudget(clusterID, "baseline pairs", overBudget, held)
		return recordHits(ctx, tx, hits, s.clock())
	})
}

func (s *Service) pair(ctx context.Context, tx pgx.Tx, clusterID uuid.UUID, cluster string, learnDays int, xs []Exception, hits map[uuid.UUID]int64,
	p *pb.BaselinePair, seq int, held *int) error {
	ns, kind, name := clip(p.GetNamespace(), 253), clip(p.GetWorkloadKind(), 63), clip(p.GetWorkloadName(), 253)
	exe, parent, digest := clip(p.GetExePath(), maxText), clip(p.GetParentExePath(), maxText), clip(p.GetImageDigest(), 100)
	if kind == "" || exe == "" || !kubernetesNames(p.GetNamespace(), p.GetWorkloadName(), p.GetPod(), p.GetNode()) {
		return nil
	}
	now := s.clock()
	// The workload's learning state: a new workload learns for learnDays, a
	// new image digest relearns for RelearnFor.
	var state, curDigest string
	var until time.Time
	err := tx.QueryRow(ctx, `SELECT state, image_digest, learn_until FROM runtime_baselines
		WHERE cluster_id = $1 AND namespace = $2 AND workload_kind = $3 AND workload_name = $4 FOR UPDATE`,
		clusterID, ns, kind, name).Scan(&state, &curDigest, &until)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		state, until = "learning", now.Add(time.Duration(learnDays)*24*time.Hour)
		if _, err := tx.Exec(ctx, `INSERT INTO runtime_baselines (cluster_id, namespace, workload_kind, workload_name, image_digest, state, learn_until, started_at, last_seen_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8)`, clusterID, ns, kind, name, digest, state, until, now); err != nil {
			return err
		}
	case err != nil:
		return err
	case digest != "" && digest != curDigest:
		state, until = "relearning", now.Add(RelearnFor)
		if _, err := tx.Exec(ctx, `UPDATE runtime_baselines SET image_digest = $5, state = $6, learn_until = $7, ready_notified = false, last_seen_at = $8
			WHERE cluster_id = $1 AND namespace = $2 AND workload_kind = $3 AND workload_name = $4`,
			clusterID, ns, kind, name, digest, state, until, now); err != nil {
			return err
		}
	default:
		if _, err := tx.Exec(ctx, `UPDATE runtime_baselines SET last_seen_at = $5 WHERE cluster_id = $1 AND namespace = $2 AND workload_kind = $3 AND workload_name = $4`,
			clusterID, ns, kind, name, now); err != nil {
			return err
		}
	}
	learning := state != "active" && now.Before(until)
	tag, err := tx.Exec(ctx, `INSERT INTO runtime_baseline_pairs (cluster_id, namespace, workload_kind, workload_name, exe_path, parent_exe_path, image_digest, learned, first_seen_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING`, clusterID, ns, kind, name, exe, parent, digest, learning, now)
	if err != nil || tag.RowsAffected() == 0 || learning {
		// Known, or learned now: nothing to report.
		return err
	}
	at := time.Unix(0, p.GetFirstSeenUnixNano())
	if p.GetFirstSeenUnixNano() <= 0 {
		at = now
	}
	sum := sha256.Sum256([]byte(ns + "\x00" + kind + "\x00" + name + "\x00" + exe + "\x00" + parent))
	e := &pb.RuntimeEvent{
		EventId: "baseline-" + hex.EncodeToString(sum[:12]), Rule: BaselineRule, Priority: "Notice", TimeUnixNano: at.UnixNano(),
		Tags: []string{"olympos", "olympos_baseline", "process"}, Node: p.GetNode(), Namespace: ns, WorkloadKind: kind, WorkloadName: name,
		Pod: p.GetPod(), Container: p.GetContainer(), ImageDigest: digest, Count: 1,
		Process: &pb.RuntimeProcess{ExePath: exe, Name: path.Base(exe), RedactedCmdline: p.GetRedactedCmdline(), CmdlineTruncated: p.GetCmdlineTruncated()},
		Fields:  map[string]string{"proc.pexepath": parent},
	}
	if parent != "" {
		e.Ancestors = []*pb.RuntimeAncestor{{Name: path.Base(parent)}}
	}
	if id, ok := excepted(xs, e); ok {
		hits[id]++
		return nil
	}
	return s.event(ctx, tx, clusterID, cluster, e, seq, held)
}

// BaselineWorkload is one workload's baseline, for the API.
type BaselineWorkload struct {
	ClusterID    uuid.UUID `json:"cluster_id"`
	ClusterName  string    `json:"cluster_name"`
	Namespace    string    `json:"namespace"`
	WorkloadKind string    `json:"workload_kind"`
	WorkloadName string    `json:"workload_name"`
	ImageDigest  string    `json:"image_digest"`
	State        string    `json:"state"`
	LearnUntil   time.Time `json:"learn_until"`
	StartedAt    time.Time `json:"started_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	Pairs        int       `json:"pairs"`
	Detected     int       `json:"detected"`
}

// activateLearned moves workloads whose learning period ended to active,
// and returns how many per cluster, for runtime.baseline_ready.
func activateLearned(ctx context.Context, tx pgx.Tx, now time.Time) (map[uuid.UUID]int, error) {
	rows, err := tx.Query(ctx, `UPDATE runtime_baselines SET state = 'active'
		WHERE state <> 'active' AND learn_until <= $1 RETURNING cluster_id`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]int{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id]++
	}
	return out, rows.Err()
}

func itoa(n int) string { return strconv.Itoa(n) }
