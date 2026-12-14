//go:build dev

package vaults_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/vaults"
)

// listNow is the API's clock in the list tests.
var listNow = time.Date(2026, time.December, 14, 12, 0, 0, 0, time.UTC)

func listEnv(t *testing.T) *apitest.Env {
	t.Helper()
	return apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		svc := &vaults.Service{DB: e.DB, Log: e.Log, KV: e.KV, KeyVaultName: "local", Now: func() time.Time { return listNow }}
		return []server.Module{&vaults.API{Svc: svc, Log: e.Log}}
	}})
}

type listFixture struct {
	prod, other   fixture
	writeCR       uuid.UUID // applied request that wrote payments v7
	openCR        uuid.UUID // open request on payments
	viewer, devOp *apitest.Client
}

// insertCR inserts a change request on one path and returns its id.
func insertCR(t *testing.T, e *apitest.Env, vaultID, maker uuid.UUID, checker *uuid.UUID, status, mount, path string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := e.DB.QueryRow(context.Background(), `INSERT INTO change_requests
		(vault_id, maker_principal_id, checker_principal_id, justification, status, expires_at, mount, path)
		VALUES ($1, $2, $3, 'test', $4, now() + interval '72 hours', $5, $6) RETURNING id`,
		vaultID, maker, checker, status, mount, path).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func mustExec(t *testing.T, e *apitest.Env, sql string, args ...any) {
	t.Helper()
	if _, err := e.DB.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
}

// seedList seeds the vault of the list tests, and a second vault with the
// same paths whose requests and findings must not leak into the first.
func seedList(t *testing.T, e *apitest.Env) listFixture {
	t.Helper()
	f := listFixture{
		prod:  seed(t, e.DB, "prod-1", map[string]string{"env": "prod"}, "e2e-tls"),
		other: seed(t, e.DB, "prod-2", map[string]string{"env": "prod"}, "e2e-tls"),
	}
	maker := e.Principal("mia", "Member", "vault-maker@env=prod")
	checker := e.Principal("carl", "Member", "vault-approver@env=prod")
	mustExec(t, e, `UPDATE principals SET display_name_snapshot = 'Mia Maker' WHERE id = $1`, maker.ID)
	// The checker has no display name: the UPN stands in.
	mustExec(t, e, `UPDATE principals SET display_name_snapshot = '', upn_snapshot = 'carl@contoso.com' WHERE id = $1`, checker.ID)

	rows := []struct {
		path     string
		keys     string
		version  int
		baseline int
		changed  time.Time
	}{
		{"shop/payments", "{API_KEY,WEBHOOK_SECRET}", 7, 2, time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)},
		{"shop/orders", "{API_KEY,DB_PASSWORD}", 12, 2, time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)},
		{"platform/argocd", "{ADMIN_PASSWORD}", 1, 1, time.Date(2025, 10, 1, 9, 0, 0, 0, time.UTC)},
		{"apps/a_b%", "{TOKEN}", 3, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)},
	}
	for _, v := range []uuid.UUID{f.prod.vaultID, f.other.vaultID} {
		for _, r := range rows {
			mustExec(t, e, `INSERT INTO vault_secret_index (vault_id, mount, path, keys, current_version, baseline_version, updated_time)
				VALUES ($1, 'secret/', $2, $3, $4, $5, $6)`, v, r.path, r.keys, r.version, r.baseline, r.changed)
		}
	}
	f.writeCR = insertCR(t, e, f.prod.vaultID, maker.ID, &checker.ID, "applied", "secret/", "shop/payments")
	mustExec(t, e, `INSERT INTO vault_managed_versions (vault_id, mount, path, version, cr_id) VALUES ($1, 'secret/', 'shop/payments', 7, $2)`,
		f.prod.vaultID, f.writeCR)
	f.openCR = insertCR(t, e, f.prod.vaultID, maker.ID, nil, "pending", "secret/", "shop/payments")
	mustExec(t, e, `INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title)
		VALUES ('vault-drift', $1, $2, 'high', 'secret/shop/orders', 'Unmanaged change')`, f.prod.clusterID, vaults.DriftControlID(f.prod.vaultID))

	// The second vault: an open request on orders, drift on argocd, and a
	// managed version of argocd. None of it belongs to the first vault.
	insertCR(t, e, f.other.vaultID, maker.ID, nil, "approved", "secret/", "shop/orders")
	mustExec(t, e, `INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title)
		VALUES ('vault-drift', $1, $2, 'high', 'secret/platform/argocd', 'Unmanaged change')`, f.other.clusterID, vaults.DriftControlID(f.other.vaultID))
	mustExec(t, e, `INSERT INTO vault_managed_versions (vault_id, mount, path, version, cr_id) VALUES ($1, 'secret/', 'apps/a_b%', 3, $2)`,
		f.other.vaultID, f.writeCR)
	// A closed request on argocd in the first vault is not waiting.
	insertCR(t, e, f.prod.vaultID, maker.ID, nil, "rejected", "secret/", "platform/argocd")

	f.viewer = e.Login(e.Principal("vic", "Member", "viewer@env=prod"))
	f.devOp = e.Login(e.Principal("dee", "Member", "admin@env=dev"))
	return f
}

func listURL(vaultID uuid.UUID, q url.Values) string {
	u := "/api/v1/vaults/" + vaultID.String() + "/secrets"
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

func getList(t *testing.T, c *apitest.Client, vaultID uuid.UUID, q url.Values) vaults.SecretsPage {
	t.Helper()
	var p vaults.SecretsPage
	if code, body := c.Raw("GET", listURL(vaultID, q), nil); code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", listURL(vaultID, q), code, body)
	} else if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
	return p
}

func paths(p vaults.SecretsPage) string {
	var out []string
	for _, it := range p.Items {
		out = append(out, it.Path)
	}
	return strings.Join(out, ",")
}

func TestSecretsListDefault(t *testing.T) {
	e := listEnv(t)
	f := seedList(t, e)
	p := getList(t, f.viewer, f.prod.vaultID, nil)

	if p.Total != 4 || p.Page != 1 || p.PerPage != 25 {
		t.Fatalf("total %d page %d per_page %d", p.Total, p.Page, p.PerPage)
	}
	if got := paths(p); got != "shop/payments,shop/orders,apps/a_b%,platform/argocd" {
		t.Fatalf("order by changed desc: %s", got)
	}
	by := map[string]vaults.SecretRow{}
	for _, it := range p.Items {
		if it.Mount != "secret/" {
			t.Fatalf("mount: %+v", it)
		}
		by[it.Path] = it
	}

	pay := by["shop/payments"]
	if pay.Status != "waiting" || pay.OpenRequestID == nil || *pay.OpenRequestID != f.openCR || pay.Version != 7 || pay.Keys != 2 {
		t.Fatalf("payments: %+v", pay)
	}
	if pay.ChangedAt == nil || !pay.ChangedAt.Equal(time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("payments changed_at: %v", pay.ChangedAt)
	}
	w := pay.WrittenBy
	if w.Kind != "olympos" || w.RequestID == nil || *w.RequestID != f.writeCR || w.Maker != "Mia Maker" || w.Approver != "carl@contoso.com" {
		t.Fatalf("payments written_by: %+v", w)
	}

	ord := by["shop/orders"]
	if ord.Status != "drift" || ord.OpenRequestID != nil || ord.WrittenBy.Kind != "outside" || ord.WrittenBy.RequestID != nil || ord.WrittenBy.Maker != "" {
		t.Fatalf("orders: %+v", ord)
	}
	argo := by["platform/argocd"]
	if argo.Status != "never_changed" || argo.WrittenBy.Kind != "imported" || argo.OpenRequestID != nil {
		t.Fatalf("argocd: %+v", argo)
	}
	ab := by["apps/a_b%"]
	if ab.Status != "" || ab.WrittenBy.Kind != "outside" {
		t.Fatalf("a_b%%: %+v", ab)
	}

	if p.Counts["waiting"] != 1 || p.Counts["drift"] != 1 || p.Counts["not_changed_180d"] != 1 || len(p.Counts) != 3 {
		t.Fatalf("counts: %v", p.Counts)
	}
	if strings.Join(p.Folders, ",") != "apps/,platform/,shop/" {
		t.Fatalf("folders: %v", p.Folders)
	}

	// The JSON shape: open_request_id and changed_at are always present,
	// written_by omits what it does not know.
	_, raw := f.viewer.Raw("GET", listURL(f.prod.vaultID, nil), nil)
	var shape struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &shape); err != nil {
		t.Fatalf("decode: %v\n%s", err, raw)
	}
	for _, it := range shape.Items {
		for _, k := range []string{"mount", "path", "keys", "version", "changed_at", "written_by", "status", "open_request_id"} {
			if _, ok := it[k]; !ok {
				t.Fatalf("item misses %q: %s", k, raw)
			}
		}
	}
	if !strings.Contains(raw, `"written_by":{"kind":"outside"}`) {
		t.Fatalf("written_by of a write outside Olympos: %s", raw)
	}
}

func TestSecretsListFilters(t *testing.T) {
	e := listEnv(t)
	f := seedList(t, e)
	cases := []struct {
		query string
		want  string
		total int
	}{
		{"q=pay", "shop/payments", 1},
		{"q=PAY", "shop/payments", 1},
		{"q=webhook_secret", "shop/payments", 1},
		{"q=api_key&sort=path&order=asc", "shop/orders,shop/payments", 2},
		{"q=secret/shop/", "shop/payments,shop/orders", 2},
		{"folder=shop", "shop/payments,shop/orders", 2},
		{"folder=/shop/", "shop/payments,shop/orders", 2},
		{"folder=sho", "", 0},
		{"mount=secret", "shop/payments,shop/orders,apps/a_b%,platform/argocd", 4},
		{"mount=other", "", 0},
		{"status=waiting", "shop/payments", 1},
		{"status=drift", "shop/orders", 1},
		{"status=never_changed", "platform/argocd", 1},
		{"changed_after=2026-12-05", "shop/payments,shop/orders", 2},
		{"changed_before=2026-12-05", "apps/a_b%,platform/argocd", 2},
		{"changed_after=2026-12-01&changed_before=2026-12-13", "shop/orders,apps/a_b%", 2},
		{"changed_after=2026-12-13T09:00:00Z", "shop/payments", 1},
		{"sort=path&order=asc", "apps/a_b%,platform/argocd,shop/orders,shop/payments", 4},
		{"sort=path&order=desc", "shop/payments,shop/orders,platform/argocd,apps/a_b%", 4},
		{"sort=keys&order=asc", "apps/a_b%,platform/argocd,shop/orders,shop/payments", 4},
		{"sort=version&order=desc", "shop/orders,shop/payments,apps/a_b%,platform/argocd", 4},
		{"sort=changed&order=asc", "platform/argocd,apps/a_b%,shop/orders,shop/payments", 4},
		// imported < olympos < outside, then the maker's name, then the path.
		{"sort=written_by&order=asc", "platform/argocd,shop/payments,apps/a_b%,shop/orders", 4},
		// waiting, drift, never_changed, none.
		{"sort=status&order=asc", "shop/payments,shop/orders,platform/argocd,apps/a_b%", 4},
		{"sort=status&order=desc", "apps/a_b%,platform/argocd,shop/orders,shop/payments", 4},
		{"per_page=10&page=2", "", 4},
		{"sort=path&order=asc&per_page=10&page=1&q=a", "apps/a_b%,platform/argocd,shop/orders,shop/payments", 4},
	}
	for _, tc := range cases {
		t.Run(tc.query, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			if err != nil {
				t.Fatal(err)
			}
			p := getList(t, f.viewer, f.prod.vaultID, q)
			if got := paths(p); got != tc.want || p.Total != tc.total {
				t.Fatalf("got %q total %d, want %q total %d", got, p.Total, tc.want, tc.total)
			}
			if p.Items == nil {
				t.Fatal("items is null, want []")
			}
			// counts and folders ignore every filter but mount.
			if tc.query != "mount=other" && (p.Counts["waiting"] != 1 || len(p.Folders) != 3) {
				t.Fatalf("counts %v folders %v", p.Counts, p.Folders)
			}
		})
	}

	p := getList(t, f.viewer, f.prod.vaultID, url.Values{"mount": {"other"}})
	if p.Counts["waiting"] != 0 || p.Counts["drift"] != 0 || p.Counts["not_changed_180d"] != 0 || len(p.Folders) != 0 {
		t.Fatalf("an unknown mount: counts %v folders %v", p.Counts, p.Folders)
	}

	// The status filter matches the condition, not the displayed status.
	mustExec(t, e, `INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title)
		VALUES ('vault-drift', $1, $2, 'high', 'secret/shop/payments', 'Unmanaged change')`, f.prod.clusterID, vaults.DriftControlID(f.prod.vaultID))
	p = getList(t, f.viewer, f.prod.vaultID, url.Values{"status": {"drift"}, "sort": {"path"}, "order": {"asc"}})
	if paths(p) != "shop/orders,shop/payments" || p.Items[1].Status != "waiting" || p.Counts["drift"] != 2 {
		t.Fatalf("drift under waiting: %s %+v %v", paths(p), p.Items, p.Counts)
	}
}

func TestSecretsListLiteralLike(t *testing.T) {
	e := listEnv(t)
	f := seed(t, e.DB, "prod-1", map[string]string{"env": "prod"}, "e2e-tls")
	for _, p := range []string{"apps/a_b%", "apps/a_b", "apps/axbyz", "apps/plain", `apps/back\slash`} {
		mustExec(t, e, `INSERT INTO vault_secret_index (vault_id, mount, path, keys, current_version, updated_time)
			VALUES ($1, 'secret/', $2, '{TOKEN}', 1, now())`, f.vaultID, p)
	}
	c := e.Login(e.Principal("vic", "Member", "viewer@env=prod"))
	for q, want := range map[string]string{
		"a_b%":  "apps/a_b%",
		"_":     "apps/a_b,apps/a_b%",
		"%":     "apps/a_b%",
		`\`:     `apps/back\slash`,
		`k\s`:   `apps/back\slash`,
		"A_B":   "apps/a_b,apps/a_b%",
		"x%y":   "",
		"token": `apps/a_b,apps/a_b%,apps/axbyz,apps/back\slash,apps/plain`,
	} {
		p := getList(t, c, f.vaultID, url.Values{"q": {q}, "sort": {"path"}, "order": {"asc"}})
		if got := paths(p); got != want {
			t.Fatalf("q=%q: got %q, want %q", q, got, want)
		}
	}
	// Unescaped, app_/ would match apps/.
	p := getList(t, c, f.vaultID, url.Values{"folder": {"app_"}})
	if p.Total != 0 {
		t.Fatalf("folder app_ matched: %s", paths(p))
	}
	if p = getList(t, c, f.vaultID, url.Values{"folder": {"apps"}}); p.Total != 5 {
		t.Fatalf("folder apps: %s", paths(p))
	}
}

func TestSecretsListEmptyVault(t *testing.T) {
	e := listEnv(t)
	f := seed(t, e.DB, "prod-1", map[string]string{"env": "prod"}, "e2e-tls")
	c := e.Login(e.Principal("vic", "Member", "viewer@env=prod"))
	_, raw := c.Raw("GET", listURL(f.vaultID, nil), nil)
	p := getList(t, c, f.vaultID, nil)
	if p.Total != 0 || p.Items == nil || len(p.Items) != 0 || p.Folders == nil || len(p.Folders) != 0 {
		t.Fatalf("empty vault: %s", raw)
	}
	if len(p.Counts) != 3 || p.Counts["waiting"] != 0 || p.Counts["drift"] != 0 || p.Counts["not_changed_180d"] != 0 {
		t.Fatalf("counts: %s", raw)
	}
	if !strings.Contains(raw, `"items":[]`) || !strings.Contains(raw, `"folders":[]`) {
		t.Fatalf("empty lists must be [] in JSON: %s", raw)
	}
}

func TestSecretsListScope(t *testing.T) {
	e := listEnv(t)
	f := seedList(t, e)
	if code, body := f.devOp.Raw("GET", listURL(f.prod.vaultID, nil), nil); code != http.StatusNotFound {
		t.Fatalf("outside scope: %d %s", code, body)
	}
	if code, _ := f.viewer.Raw("GET", listURL(uuid.New(), nil), nil); code != http.StatusNotFound {
		t.Fatalf("unknown vault: %d", code)
	}
	// Scope is checked before the query: outside scope, a bad query is 404 too.
	if code, _ := f.devOp.Raw("GET", listURL(f.prod.vaultID, url.Values{"per_page": {"30"}}), nil); code != http.StatusNotFound {
		t.Fatalf("outside scope with a bad query: %d", code)
	}
	code, body := f.viewer.Raw("GET", listURL(f.prod.vaultID, url.Values{"per_page": {"30"}, "page": {"100001"}, "sort": {"name"}}), nil)
	var res struct {
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
	if code != http.StatusUnprocessableEntity || res.Fields["per_page"] == "" || res.Fields["page"] == "" || res.Fields["sort"] == "" {
		t.Fatalf("bad params: %d %s", code, body)
	}
}

func TestSecretsListPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("performance test")
	}
	e := listEnv(t)
	f := seed(t, e.DB, "prod-1", map[string]string{"env": "prod"}, "e2e-tls")
	maker := e.Principal("mia", "Member", "vault-maker@env=prod")
	checker := e.Principal("carl", "Member", "vault-approver@env=prod")
	ctx := context.Background()

	// 5 000 secrets in 50 folders of one mount, two keys each.
	mustExec(t, e, `INSERT INTO vault_secret_index (vault_id, mount, path, keys, current_version, baseline_version, updated_time)
		SELECT $1, 'secret/', 'team-' || (g % 50) || '/svc-' || g, ARRAY['API_KEY', 'KEY_' || g], 2 + g % 20, 1,
		       $2::timestamptz - g * interval '1 hour'
		  FROM generate_series(1, 5000) g`, f.vaultID, listNow)
	// 500 with a managed current version, each written by its own request.
	mustExec(t, e, `WITH crs AS (
		INSERT INTO change_requests (vault_id, maker_principal_id, checker_principal_id, justification, status, expires_at, mount, path)
		SELECT $1, $2, $3, 'perf', 'applied', now(), 'secret/', 'team-' || (g % 50) || '/svc-' || g
		  FROM generate_series(1, 500) g RETURNING id, path)
		INSERT INTO vault_managed_versions (vault_id, mount, path, version, cr_id)
		SELECT $1, 'secret/', i.path, i.current_version, crs.id
		  FROM crs JOIN vault_secret_index i ON i.vault_id = $1 AND i.mount = 'secret/' AND i.path = crs.path`,
		f.vaultID, maker.ID, checker.ID)
	// 50 with an open request, 50 with drift.
	mustExec(t, e, `INSERT INTO change_requests (vault_id, maker_principal_id, justification, status, expires_at, mount, path)
		SELECT $1, $2, 'perf', 'pending', now() + interval '72 hours', 'secret/', 'team-' || (g % 50) || '/svc-' || g
		  FROM generate_series(1001, 1050) g`, f.vaultID, maker.ID)
	mustExec(t, e, `INSERT INTO findings (source, cluster_id, control_id, severity, resource_ref, title)
		SELECT 'vault-drift', $1, $2, 'high', 'secret/team-' || (g % 50) || '/svc-' || g, 'Unmanaged change'
		  FROM generate_series(2001, 2050) g`, f.clusterID, vaults.DriftControlID(f.vaultID))
	if _, err := e.DB.Exec(ctx, `ANALYZE vault_secret_index; ANALYZE vault_managed_versions; ANALYZE change_requests; ANALYZE findings`); err != nil {
		t.Fatal(err)
	}

	c := e.Login(e.Principal("vic", "Member", "viewer@env=prod"))
	median := func(q url.Values, check func(vaults.SecretsPage)) time.Duration {
		var ds []time.Duration
		for i := 0; i < 5; i++ {
			start := time.Now()
			p := getList(t, c, f.vaultID, q)
			ds = append(ds, time.Since(start))
			check(p)
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[2]
	}
	def := median(nil, func(p vaults.SecretsPage) {
		if p.Total != 5000 || len(p.Items) != 25 || p.Counts["waiting"] != 50 || p.Counts["drift"] != 50 || len(p.Folders) != 50 {
			t.Fatalf("default page: total %d items %d counts %v folders %d", p.Total, len(p.Items), p.Counts, len(p.Folders))
		}
	})
	withQ := median(url.Values{"q": {"svc-12"}}, func(p vaults.SecretsPage) {
		if p.Total != 111 { // svc-12, svc-120..129, svc-1200..1299
			t.Fatalf("q page: total %d", p.Total)
		}
	})
	t.Logf("median of 5 calls over 5 000 secrets: default %v, q %v", def, withQ)
	if def > 300*time.Millisecond || withQ > 300*time.Millisecond {
		t.Fatalf("too slow: default %v, q %v (limit 300ms)", def, withQ)
	}
}

// TestSecretsListFoldersTruncated: folders stops at 500 and says so.
func TestSecretsListFoldersTruncated(t *testing.T) {
	e := listEnv(t)
	f := seed(t, e.DB, "prod-1", map[string]string{"env": "prod"}, "e2e-tls")
	c := e.Login(e.Principal("vic", "Member", "viewer@env=prod"))
	// 500 folders: f001/ .. f500/, one secret each.
	mustExec(t, e, `INSERT INTO vault_secret_index (vault_id, mount, path, keys, current_version)
		SELECT $1, 'secret/', 'f' || lpad(g::text, 3, '0') || '/s', '{K}', 1 FROM generate_series(1, 500) g`, f.vaultID)
	_, raw := c.Raw("GET", listURL(f.vaultID, nil), nil)
	p := getList(t, c, f.vaultID, nil)
	if len(p.Folders) != 500 || p.FoldersTruncated || !strings.Contains(raw, `"folders_truncated":false`) {
		t.Fatalf("500 folders: %d, truncated %v", len(p.Folders), p.FoldersTruncated)
	}
	// The 501st folder sorts last (byte order) and is the one left out.
	mustExec(t, e, `INSERT INTO vault_secret_index (vault_id, mount, path, keys, current_version) VALUES ($1, 'secret/', 'zz/s', '{K}', 1)`, f.vaultID)
	p = getList(t, c, f.vaultID, nil)
	if len(p.Folders) != 500 || !p.FoldersTruncated || p.Folders[499] != "f500/" {
		t.Fatalf("501 folders: %d, truncated %v, last %q", len(p.Folders), p.FoldersTruncated, p.Folders[len(p.Folders)-1])
	}
}
