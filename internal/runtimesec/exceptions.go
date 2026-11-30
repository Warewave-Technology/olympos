package runtimesec

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/inventory"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Exceptions (docs/design/runtime-security.md › Exceptions). The server
// evaluates them on ingest: a matching event opens no incident, is not
// stored and sends no alert; the exception counts the hit.

// MaxExceptionTTL is the longest an exception may last. Every exception
// has an expiry (migration 00035).
const MaxExceptionTTL = 365 * 24 * time.Hour

// Exception is a runtime exception.
type Exception struct {
	ID              uuid.UUID  `json:"id"`
	Rule            string     `json:"rule"`
	ClusterSelector string     `json:"cluster_selector"`
	Namespace       string     `json:"namespace"`
	WorkloadKind    string     `json:"workload_kind"`
	WorkloadName    string     `json:"workload_name"`
	ExePath         string     `json:"exe_path"`
	Reason          string     `json:"reason"`
	ExpiresAt       *time.Time `json:"expires_at"`
	Hits            int64      `json:"hits"`
	LastHitAt       *time.Time `json:"last_hit_at"`
	CreatedBy       string     `json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedBy       string     `json:"updated_by"`
	UpdatedAt       time.Time  `json:"updated_at"`
	// Expired: past expires_at; it no longer matches and is kept as history.
	Expired bool `json:"expired"`
}

// matches reports whether e (on a cluster the selector matched) is covered.
func (x Exception) matches(e *pb.RuntimeEvent) bool {
	return x.Rule == e.GetRule() && wild(x.Namespace, e.GetNamespace()) && wild(x.WorkloadKind, e.GetWorkloadKind()) &&
		wild(x.WorkloadName, e.GetWorkloadName()) && (x.ExePath == "" || x.ExePath == e.GetProcess().GetExePath())
}

func wild(pattern, v string) bool { return pattern == "*" || pattern == v }

var (
	nsRE   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	kindRE = regexp.MustCompile(`^[A-Z][A-Za-z]{0,62}$`)
	nameRE = regexp.MustCompile(`^[a-z0-9]([-.a-z0-9]{0,251}[a-z0-9])?$`)
)

// validate checks an exception's fields and normalizes them. It returns
// field errors (empty when valid).
func (x *Exception) validate(now time.Time) map[string]string {
	errs := map[string]string{}
	x.Rule = strings.TrimSpace(x.Rule)
	x.Reason = strings.TrimSpace(x.Reason)
	x.Namespace = strings.TrimSpace(x.Namespace)
	x.WorkloadKind = strings.TrimSpace(x.WorkloadKind)
	x.WorkloadName = strings.TrimSpace(x.WorkloadName)
	x.ExePath = strings.TrimSpace(x.ExePath)
	for _, f := range []*string{&x.Namespace, &x.WorkloadKind, &x.WorkloadName} {
		if *f == "" {
			*f = "*"
		}
	}
	switch {
	case x.Rule == "":
		errs["rule"] = "the Falco rule name, exactly"
	case len(x.Rule) > maxRule || !utf8.ValidString(x.Rule):
		errs["rule"] = "at most 200 bytes of UTF-8"
	}
	sc, err := authz.ParseScope(x.ClusterSelector)
	if err != nil {
		errs["cluster_selector"] = "all, or a label selector such as env=prod"
	} else {
		x.ClusterSelector = sc.String()
	}
	if x.Namespace != "*" && !nsRE.MatchString(x.Namespace) {
		errs["namespace"] = "a namespace name, or * for any"
	}
	if x.WorkloadKind != "*" && !kindRE.MatchString(x.WorkloadKind) {
		errs["workload_kind"] = "Deployment, StatefulSet, DaemonSet, CronJob, Job, Pod or Node, or * for any"
	}
	if x.WorkloadName != "*" && !nameRE.MatchString(x.WorkloadName) {
		errs["workload_name"] = "a workload name, or * for any"
	}
	if x.ExePath != "" && (!strings.HasPrefix(x.ExePath, "/") || len(x.ExePath) > maxText || strings.ContainsAny(x.ExePath, "\n\r\x00")) {
		errs["exe_path"] = "an absolute path such as /usr/bin/apt-get, or empty for any process"
	}
	switch {
	case x.Reason == "":
		errs["reason"] = "say why this is expected"
	case len(x.Reason) > 1024 || !utf8.ValidString(x.Reason):
		errs["reason"] = "at most 1 KiB of UTF-8"
	}
	switch {
	case x.ExpiresAt == nil:
		errs["expires_at"] = "required: at most 365 days from now"
	case !x.ExpiresAt.After(now):
		errs["expires_at"] = "must be in the future"
	case x.ExpiresAt.Sub(now) > MaxExceptionTTL:
		errs["expires_at"] = "at most 365 days from now"
	}
	return errs
}

// appliesTo describes the exception in one line ("env=prod · shop ·
// Deployment web · /usr/bin/apt-get").
func (x Exception) appliesTo() string {
	parts := []string{x.ClusterSelector, x.Namespace}
	switch {
	case x.WorkloadKind == "*" && x.WorkloadName == "*":
		parts = append(parts, "any workload")
	default:
		parts = append(parts, x.WorkloadKind+" "+x.WorkloadName)
	}
	if x.ExePath != "" {
		parts = append(parts, x.ExePath)
	}
	return strings.Join(parts, " · ")
}

// activeExceptions returns the exceptions that apply to a cluster now.
func activeExceptions(ctx context.Context, q store.Querier, clusterID uuid.UUID, now time.Time) ([]Exception, error) {
	var lbl map[string]string
	if err := q.QueryRow(ctx, `SELECT labels FROM clusters WHERE id = $1`, clusterID).Scan(&lbl); err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT id, rule, cluster_selector, namespace, workload_kind, workload_name, exe_path FROM runtime_exceptions
		WHERE deleted_at IS NULL AND expires_at > $1`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Exception
	for rows.Next() {
		var x Exception
		if err := rows.Scan(&x.ID, &x.Rule, &x.ClusterSelector, &x.Namespace, &x.WorkloadKind, &x.WorkloadName, &x.ExePath); err != nil {
			return nil, err
		}
		if sc, err := authz.ParseScope(x.ClusterSelector); err == nil && sc.Matches(lbl) {
			out = append(out, x)
		}
	}
	return out, rows.Err()
}

// excepted returns the exception that covers e, if any.
func excepted(xs []Exception, e *pb.RuntimeEvent) (uuid.UUID, bool) {
	for _, x := range xs {
		if x.matches(e) {
			return x.ID, true
		}
	}
	return uuid.Nil, false
}

// recordHits adds the hits of one batch.
func recordHits(ctx context.Context, tx pgx.Tx, hits map[uuid.UUID]int64, at time.Time) error {
	for id, n := range hits {
		if _, err := tx.Exec(ctx, `UPDATE runtime_exceptions SET hits = `+addHits+`, last_hit_at = GREATEST(COALESCE(last_hit_at, $3), $3) WHERE id = $1`,
			id, n, at); err != nil {
			return err
		}
	}
	return nil
}

// editRefusal says why sub may not have an exception with this cluster
// selector, or "" when it may: "all" needs PermRuntimeExceptions with scope
// all. A selector needs it through a grant whose scope contains the
// selector, so that no cluster registered or relabelled later falls under it
// from outside that scope. A selector that names clusters
// (olympos.io/cluster=<name>, as Create exception fills it in) may instead
// name clusters that are in scope now. Either way it must match at least one
// cluster now (the rule of synthetic scenarios).
func editRefusal(ctx context.Context, q store.Querier, sub *authz.Subject, selector string) (string, error) {
	if sub.CanGlobal(authz.PermRuntimeExceptions) {
		return "", nil
	}
	if !sub.CanAny(authz.PermRuntimeExceptions) {
		return "your role does not allow this action", nil
	}
	sc, err := authz.ParseScope(selector)
	if err != nil {
		return "invalid cluster selector", nil
	}
	if sc.All() {
		return "An exception for all clusters needs the security-admin role with scope all. Choose clusters matching labels in your scope.", nil
	}
	within := sub.CanWithin(authz.PermRuntimeExceptions, sc)
	if !within && !sc.Pins(inventory.ClusterNameLabel) {
		return fmt.Sprintf("The selector must lie inside your security-admin scope (%s): add its labels to the selector, or name clusters with %s=<name>.",
			strings.Join(sub.Scopes(authz.PermRuntimeExceptions), " or "), inventory.ClusterNameLabel), nil
	}
	rows, err := q.Query(ctx, `SELECT labels FROM clusters WHERE status <> 'revoked'`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	n, outside := 0, 0
	for rows.Next() {
		var lbl map[string]string
		if err := rows.Scan(&lbl); err != nil {
			return "", err
		}
		if !sc.Matches(lbl) {
			continue
		}
		n++
		if !within && !sub.Can(authz.PermRuntimeExceptions, lbl) {
			outside++
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	switch {
	case n == 0:
		return "The selector matches no cluster now. An exception on a selector must apply to at least one cluster in your scope.", nil
	case outside == 1:
		return "The exception would apply to 1 cluster outside your security-admin scope. Narrow the selector.", nil
	case outside > 1:
		return fmt.Sprintf("The exception would apply to %d clusters outside your security-admin scope. Narrow the selector.", outside), nil
	}
	return "", nil
}
