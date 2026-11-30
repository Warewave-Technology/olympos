package runtimesec

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/store"
)

func mkException(t *testing.T, db *store.DB, rule, selector, ns, kind, name, exe string, expires *time.Time) uuid.UUID {
	t.Helper()
	if expires == nil {
		in90 := time.Now().Add(90 * 24 * time.Hour)
		expires = &in90
	}
	var id uuid.UUID
	if err := db.QueryRow(context.Background(), `INSERT INTO runtime_exceptions (rule, cluster_selector, namespace, workload_kind, workload_name, exe_path, reason, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,'expected',$7) RETURNING id`, rule, selector, ns, kind, name, exe, expires).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func hits(t *testing.T, db *store.DB, id uuid.UUID) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow(context.Background(), `SELECT hits FROM runtime_exceptions WHERE id = $1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestExceptionsOnIngest(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	prod := mkCluster(t, s.DB, "prod", map[string]string{"env": "prod"})
	past := c.t.Add(-time.Hour)
	shell := "Terminal shell in container"
	inShop := mkException(t, s.DB, shell, "env=prod", "shop", "*", "*", "", nil)
	other := mkException(t, s.DB, shell, "env=dev", "*", "*", "*", "", nil)
	expired := mkException(t, s.DB, "Read sensitive file untrusted", "all", "*", "*", "*", "", &past)
	exe := mkException(t, s.DB, "Launch Package Management Process in Container", "all", "*", "Deployment", "web", "/usr/bin/apt-get", nil)

	e := ev("e1", shell, "Warning", "web-1", c.t)
	e.Count = 3
	apk := ev("e3", "Launch Package Management Process in Container", "Error", "web-1", c.t)
	apk.Process.ExePath = "/sbin/apk"
	apt := ev("e4", apk.Rule, "Error", "web-1", c.t)
	apt.Process.ExePath = "/usr/bin/apt-get"
	if err := s.Events(ctx, prod, &pb.RuntimeEventBatch{Events: []*pb.RuntimeEvent{e, ev("e2", "Read sensitive file untrusted", "Warning", "web-1", c.t), apk, apt}}); err != nil {
		t.Fatal(err)
	}
	if hits(t, s.DB, inShop) != 3 || hits(t, s.DB, other) != 0 || hits(t, s.DB, expired) != 0 || hits(t, s.DB, exe) != 1 {
		t.Fatalf("hits inShop=%d other=%d expired=%d exe=%d", hits(t, s.DB, inShop), hits(t, s.DB, other), hits(t, s.DB, expired), hits(t, s.DB, exe))
	}
	var rules []string
	rows, _ := s.DB.Query(ctx, `SELECT rule FROM runtime_incidents ORDER BY rule`)
	for rows.Next() {
		var r string
		_ = rows.Scan(&r)
		rules = append(rules, r)
	}
	rows.Close()
	// The excepted shell and apt-get opened nothing and were not stored; the
	// expired exception and another process path do not match.
	if len(rules) != 2 || rules[0] != "Launch Package Management Process in Container" || rules[1] != "Read sensitive file untrusted" {
		t.Fatalf("incidents %v", rules)
	}
	var stored int
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM runtime_events WHERE event_id IN ('e1', 'e4')`).Scan(&stored)
	if stored != 0 {
		t.Fatalf("%d excepted events stored", stored)
	}
	if o := outbox(t, s.DB); len(o) != 2 {
		t.Fatalf("alerts %+v", o)
	}
	// A deleted exception stops matching.
	if _, err := s.DB.Exec(ctx, `UPDATE runtime_exceptions SET deleted_at = now() WHERE id = $1`, inShop); err != nil {
		t.Fatal(err)
	}
	if err := s.Events(ctx, prod, &pb.RuntimeEventBatch{Events: []*pb.RuntimeEvent{ev("e5", shell, "Warning", "web-1", c.t)}}); err != nil {
		t.Fatal(err)
	}
	if hits(t, s.DB, inShop) != 3 || len(incidents(t, s.DB)) != 3 {
		t.Fatal("a deleted exception still matched")
	}
}

func TestExceptionExpiryNotifiesOnce(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	soon := c.t.Add(time.Hour)
	mkException(t, s.DB, "Terminal shell in container", "all", "*", "*", "*", "", &soon)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if o := outbox(t, s.DB); len(o) != 0 {
		t.Fatalf("before the expiry: %+v", o)
	}
	c.t = c.t.Add(2 * time.Hour)
	for range 2 {
		if err := s.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	o := outbox(t, s.DB)
	if len(o) != 1 || o[0].Type != "runtime.exception_changed" || o[0].Title != "Runtime exception expired: Terminal shell in container on all · * · any workload" {
		t.Fatalf("expiry %+v", o)
	}
}

func TestExceptionValidate(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	far := now.Add(MaxExceptionTTL + time.Hour)
	in90 := now.Add(90 * 24 * time.Hour)
	ok := Exception{Rule: "Terminal shell in container", ClusterSelector: "env=prod", Reason: "devs debug with kubectl exec", ExpiresAt: &in90}
	if errs := ok.validate(now); len(errs) != 0 || ok.Namespace != "*" || ok.WorkloadKind != "*" || ok.WorkloadName != "*" {
		t.Fatalf("valid: %v %+v", errs, ok)
	}
	// Every exception expires within 365 days: no expiry is refused.
	never := ok
	never.ExpiresAt = nil
	if errs := never.validate(now); errs["expires_at"] == "" {
		t.Fatalf("an exception without an expiry: %v", errs)
	}
	bad := Exception{Rule: " ", ClusterSelector: "env in (", Namespace: "Shop!", WorkloadKind: "deployment", WorkloadName: "Web_1", ExePath: "apt-get", Reason: "", ExpiresAt: &far}
	errs := bad.validate(now)
	for _, f := range []string{"rule", "cluster_selector", "namespace", "workload_kind", "workload_name", "exe_path", "reason", "expires_at"} {
		if errs[f] == "" {
			t.Errorf("no error for %s: %v", f, errs)
		}
	}
}

func TestExceptionNeedsExpiryInDB(t *testing.T) {
	s, _ := newService(t)
	if _, err := s.DB.Exec(context.Background(), `INSERT INTO runtime_exceptions (rule, reason) VALUES ('x', 'expected')`); err == nil {
		t.Fatal("the database stored an exception without an expiry")
	}
}

// TestEditRefusalScope: a scoped security-admin's selector must lie inside
// the grant, not only match clusters inside it now (review v0.5 #14).
func TestEditRefusalScope(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	mkCluster(t, s.DB, "prod", map[string]string{"env": "prod", "team": "a", "olympos.io/cluster": "prod"})
	mkCluster(t, s.DB, "dev", map[string]string{"env": "dev", "olympos.io/cluster": "dev"})
	prod, _ := authz.ParseScope("env=prod")
	sub := &authz.Subject{Principal: authz.Principal{AccountEnabled: true, Issuer: "local"}, ActiveIssuer: "local",
		Grants: []authz.Grant{{Role: authz.RoleSecurityAdmin, Scope: prod}}}
	for sel, want := range map[string]string{
		"env=prod,team=a":   "",
		"env=prod":          "",
		"team=a":            "must lie inside your security-admin scope",
		"env in (prod,dev)": "must lie inside your security-admin scope",
		"env=prod,team=b":   "matches no cluster now",
		"all":               "needs the security-admin role with scope all",
		// Create exception fills in the cluster's name: checked against the
		// clusters it names.
		"olympos.io/cluster=prod":          "",
		"olympos.io/cluster=prod,team=a":   "",
		"olympos.io/cluster=dev":           "1 cluster outside your security-admin scope",
		"olympos.io/cluster in (prod,dev)": "1 cluster outside your security-admin scope",
		"olympos.io/cluster=gone":          "matches no cluster now",
	} {
		msg, err := editRefusal(ctx, s.DB, sub, sel)
		if err != nil {
			t.Fatal(err)
		}
		if (want == "") != (msg == "") || !strings.Contains(msg, want) {
			t.Errorf("%s: refusal %q, want %q", sel, msg, want)
		}
	}
}
