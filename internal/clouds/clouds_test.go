//go:build dev

package clouds

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure/armtest"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/store"
)

const (
	tenant   = "11111111-2222-4333-8444-555555555555"
	client   = "6c1e0000-1111-4222-8333-444444449a02"
	oid      = "5b0f1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b"
	serverMI = "99999999-8888-4777-8666-555555555555"
	prodSub  = "8f21a3d4-0000-4c1e-9a02-00000000c04a"
	devSub   = "71e00000-1111-4222-8333-000000004a2d"
	legacy   = "e8a20000-3333-4444-8555-0000000009cc"
	td       = "azure/testdata/"
)

type env struct {
	e   *apitest.Env
	svc *Service
	rec *armtest.Recorder
	api *API
}

// azureFixtures records the answers of the connection check and the
// inventory of the prod subscription.
func azureFixtures(t *testing.T, rec *armtest.Recorder) {
	rec.File("GET", "/tenants", td+"tenants.json")
	rec.Handle("GET", "/subscriptions", func(r *http.Request) (int, http.Header, []byte) {
		f := td + "subscriptions-1.json"
		if r.URL.Query().Get("$skiptoken") != "" {
			f = td + "subscriptions-2.json"
		}
		return 200, nil, read(t, f)
	})
	rec.File("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Authorization/roleAssignments", td+"role-assignments-prod.json")
	// The dev subscription: Reader only, at the subscription.
	rec.JSON("GET", "/subscriptions/"+devSub+"/providers/Microsoft.Authorization/roleAssignments", 200,
		`{"value":[{"properties":{"roleDefinitionId":"/subscriptions/`+devSub+`/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7","scope":"/subscriptions/`+devSub+`","principalType":"ServicePrincipal"}}]}`)
	// The legacy subscription: its role assignments cannot be read.
	rec.JSON("GET", "/subscriptions/"+legacy+"/providers/Microsoft.Authorization/roleAssignments", 403, `{"error":{"code":"AuthorizationFailed","message":"no"}}`)
	for sub, files := range map[string]map[string]string{
		prodSub: {"acdd72a7-3385-48ef-bd42-f606fba81ae7": "reader", "39bc4728-0917-49c7-9d2c-d95423bc2eb4": "security-reader",
			"72fafb9e-0641-4937-9268-a91bfd8191a3": "cost-management-reader", "b24988ac-6180-42a0-ab88-20f7382dd24c": "contributor"},
		devSub: {"acdd72a7-3385-48ef-bd42-f606fba81ae7": "reader"},
	} {
		for g, f := range files {
			rec.File("GET", "/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions/"+g, td+"role-definition-"+f+".json")
		}
	}
	rec.Handle("POST", "/providers/Microsoft.ResourceGraph/resources", func(r *http.Request) (int, http.Header, []byte) {
		var b struct {
			Subscriptions []string
			Options       map[string]any
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if len(b.Subscriptions) == 1 && b.Subscriptions[0] != prodSub {
			return 200, nil, []byte(`{"data":[]}`)
		}
		if b.Options["$skipToken"] == "cGFnZS0y" {
			return 200, nil, read(t, td+"arg-inventory-2.json")
		}
		return 200, nil, read(t, td+"arg-inventory-1.json")
	})
	rec.File("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.ContainerService/locations/northeurope/kubernetesVersions", td+"kubernetes-versions-northeurope.json")
}

func read(t *testing.T, f string) []byte {
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newEnv(t *testing.T) *env {
	x := &env{}
	x.e = apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		x.rec = armtest.New(t, oid)
		x.svc = &Service{DB: e.DB, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Envelope: e.Envelope,
			Settings: &Settings{DB: e.DB}, ServerClientIDs: []string{serverMI}, Transport: x.rec, RetryDelay: time.Millisecond,
			Credential: func(azure.Identity) (azcore.TokenCredential, error) {
				return &armtest.Credential{OID: oid, TID: tenant}, nil
			}}
		x.api = &API{Service: x.svc}
		return []server.Module{x.api}
	}})
	azureFixtures(t, x.rec)
	return x
}

func (x *env) admin() *apitest.Client {
	return x.e.Login(x.e.Principal("admin", "Member", "admin@all"))
}

func count(t *testing.T, db *store.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func connect(t *testing.T, x *env) ConnectionView {
	var v ConnectionView
	if code := x.admin().Do("PUT", "/api/v1/clouds/azure/connection", map[string]any{"tenant_id": tenant, "kind": "managed_identity", "client_id": client}, &v); code != 200 {
		t.Fatalf("connect: %d", code)
	}
	return v
}

func TestConnectAndCheck(t *testing.T) {
	x := newEnv(t)
	v := connect(t, x)
	if !v.Connected || v.TenantDomain != "contoso.onmicrosoft.com" || v.TenantName != "Contoso" || v.Identity.ObjectID != oid || v.Graph != "not_used" || v.LastCheckError != "" {
		t.Fatalf("%+v", v)
	}
	by := map[string]ConnectionSubscription{}
	for _, s := range v.Subscriptions {
		by[s.SubscriptionID] = s
	}
	if len(by) != 3 || !by[prodSub].Monitored || by[prodSub].Status != "OK" || by[devSub].Status != "Reader only" ||
		by[legacy].RolesError == "" || by[legacy].Status != "No Reader" {
		t.Fatalf("subscriptions: %+v", v.Subscriptions)
	}
	// The self-check: Contributor through a group on a resource group of
	// prod is write-capable; the banner and one event a day.
	if len(v.WriteRoles) != 1 || v.WriteRoles[0].Role != "Contributor" {
		t.Fatalf("write roles: %+v", v.WriteRoles)
	}
	if code := x.admin().Do("POST", "/api/v1/clouds/azure/connection/check", nil, &v); code != 200 {
		t.Fatalf("check: %d", code)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cloud.self_write_access'`); n != 1 {
		t.Fatalf("self_write_access events: %d", n)
	}
	// Unticking prod leaves no write-capable role on a monitored
	// subscription: the banner goes.
	var s ConnectionSubscription
	if code := x.admin().Do("PATCH", "/api/v1/clouds/azure/subscriptions/"+prodSub, map[string]any{"monitored": false}, &s); code != 200 || s.Monitored {
		t.Fatalf("untick: %d %+v", code, s)
	}
	if code := x.admin().Do("GET", "/api/v1/clouds/azure/connection", nil, &v); code != 200 || len(v.WriteRoles) != 0 {
		t.Fatalf("after untick: %d %+v", code, v.WriteRoles)
	}
	// Only the identity's own assignments were read, never Graph, and every
	// call was on the allowlist (the recorder fails the test otherwise).
	for _, c := range x.rec.Calls() {
		if strings.Contains(c, "roleAssignments") && !strings.Contains(c, oid) {
			t.Fatalf("role assignments of another principal: %s", c)
		}
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM activity_log WHERE action IN ('cloud.connection.updated', 'cloud.subscription.updated')`); n != 2 {
		t.Fatalf("activity: %d", n)
	}
}

// Without a domain in Azure's answer the tenant's display name is kept, and
// without either the page shows the tenant ID (both empty).
func TestTenantNameWithoutDomain(t *testing.T) {
	x := newEnv(t)
	x.rec.JSON("GET", "/tenants", 200, `{"value":[{"tenantId":"`+tenant+`","displayName":"Contoso Ltd","tenantCategory":"Home"}]}`)
	if v := connect(t, x); v.TenantDomain != "" || v.TenantName != "Contoso Ltd" {
		t.Fatalf("%+v", v)
	}
	x.rec.JSON("GET", "/tenants", 200, `{"value":[{"tenantId":"`+tenant+`","tenantCategory":"Home"}]}`)
	var v ConnectionView
	if code := x.admin().Do("POST", "/api/v1/clouds/azure/connection/check", nil, &v); code != 200 || v.TenantDomain != "" || v.TenantName != "" || v.TenantID != tenant {
		t.Fatalf("%d %+v", code, v)
	}
}

func TestConnectionInput(t *testing.T) {
	x := newEnv(t)
	a := x.admin()
	for _, c := range []struct {
		body  map[string]any
		field string
	}{
		{map[string]any{"tenant_id": tenant, "kind": "managed_identity", "client_id": serverMI}, "client_id"},
		{map[string]any{"tenant_id": tenant, "kind": "managed_identity", "client_id": strings.ToUpper(serverMI)}, "client_id"},
		{map[string]any{"tenant_id": tenant, "kind": "client_secret", "client_id": client}, "kind"},
		{map[string]any{"tenant_id": tenant, "kind": "certificate", "client_id": client}, "certificate_pem"},
		{map[string]any{"tenant_id": tenant, "kind": "workload_identity", "client_id": client, "token_file": "/etc/olympos/config.yaml"}, "token_file"},
		{map[string]any{"tenant_id": "contoso", "kind": "managed_identity", "client_id": client}, "tenant_id"},
	} {
		var out struct{ Fields map[string]string }
		if code := a.Do("PUT", "/api/v1/clouds/azure/connection", c.body, &out); code != 422 || out.Fields[c.field] == "" {
			t.Errorf("%v: %d %v", c.body, code, out.Fields)
		}
	}
	// A client secret field does not exist.
	if code, _ := a.Raw("PUT", "/api/v1/clouds/azure/connection", map[string]any{"tenant_id": tenant, "kind": "managed_identity", "client_id": client, "client_secret": "x"}); code != 400 {
		t.Errorf("client_secret: %d", code)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_connections`); n != 0 {
		t.Fatalf("stored: %d", n)
	}
	// Admin with scope all only.
	op := x.e.Login(x.e.Principal("op", "Member", "admin@env=prod", "operator@all"))
	for _, m := range []struct{ method, path string }{{"GET", "/api/v1/clouds/azure/connection"}, {"PUT", "/api/v1/clouds/azure/connection"},
		{"DELETE", "/api/v1/clouds/azure/connection"}, {"POST", "/api/v1/clouds/azure/connection/check"}, {"GET", "/api/v1/clouds/settings"},
		{"PUT", "/api/v1/clouds/settings"}, {"PATCH", "/api/v1/clouds/azure/subscriptions/" + prodSub}} {
		if code, _ := op.Raw(m.method, m.path, map[string]any{}); code != 403 {
			t.Errorf("%s %s: %d", m.method, m.path, code)
		}
	}
}

func rsaPEM(t *testing.T) string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "olympos-clouds"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24 * 365)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

// The certificate is sealed, never returned or logged, and kept when a
// save leaves it out.
func TestCertificateIsSealed(t *testing.T) {
	x := newEnv(t)
	opened := 0
	x.svc.Credential = func(i azure.Identity) (azcore.TokenCredential, error) {
		if i.Kind == azure.Certificate && strings.Contains(string(i.CertificatePEM), "PRIVATE KEY") {
			opened++
		}
		return &armtest.Credential{OID: oid, TID: tenant}, nil
	}
	p := rsaPEM(t)
	a := x.admin()
	code, body := a.Raw("PUT", "/api/v1/clouds/azure/connection", map[string]any{"tenant_id": tenant, "kind": "certificate", "client_id": client, "certificate_pem": p})
	if code != 200 || strings.Contains(body, "PRIVATE KEY") || !strings.Contains(body, `"certificate_thumbprint":"`) {
		t.Fatalf("%d %s", code, body)
	}
	if opened != 1 {
		t.Fatalf("the credential was built from the certificate %d times", opened)
	}
	var ct []byte
	if err := x.e.DB.QueryRow(context.Background(), `SELECT certificate_ciphertext FROM cloud_connections`).Scan(&ct); err != nil || strings.Contains(string(ct), "PRIVATE KEY") {
		t.Fatalf("stored in the clear: %v", err)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM activity_log WHERE details::text LIKE '%PRIVATE KEY%' OR details::text LIKE '%BEGIN%'`); n != 0 {
		t.Fatal("certificate in the activity log")
	}
	// Saved again without the PEM: the sealed one stays and still opens.
	x.svc.forget()
	if code, body := a.Raw("PUT", "/api/v1/clouds/azure/connection", map[string]any{"tenant_id": tenant, "kind": "certificate", "client_id": client}); code != 200 || strings.Contains(body, "last_check_error") {
		t.Fatalf("%d %s", code, body)
	}
	if opened != 2 {
		t.Fatalf("the sealed certificate did not open: %d", opened)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_connections WHERE certificate_ciphertext IS NOT NULL`); n != 1 {
		t.Fatal("sealed certificate lost")
	}
	// Another kind drops it.
	if code := a.Do("PUT", "/api/v1/clouds/azure/connection", map[string]any{"tenant_id": tenant, "kind": "managed_identity", "client_id": client}, nil); code != 200 {
		t.Fatal(code)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_connections WHERE certificate_ciphertext IS NULL AND certificate_thumbprint = ''`); n != 1 {
		t.Fatal("certificate kept for a managed identity")
	}
}

func collect(t *testing.T, x *env) {
	t.Helper()
	col := &Collector{Service: x.svc}
	if err := col.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestInventory(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	collect(t, x)
	ctx := context.Background()
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_resources r JOIN cloud_subscriptions s ON s.id = r.subscription_id WHERE s.subscription_id = $1 AND deleted_at IS NULL`, prodSub); n != 4 {
		t.Fatalf("prod resources: %d", n)
	}
	var props string
	if err := x.e.DB.QueryRow(ctx, `SELECT props::text FROM cloud_resources WHERE name = 'aks-batch-neu'`).Scan(&props); err != nil ||
		!strings.Contains(props, `"past_end_of_support": true`) {
		t.Fatalf("aks-batch-neu: %s %v", props, err)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_resources WHERE props::text LIKE '%CANARY%' OR tags::text LIKE '%CANARY%'`); n != 0 {
		t.Fatal("a property outside the positive list was stored")
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_inventory_runs WHERE status = 'ok' AND added = 4`); n != 1 {
		t.Fatal("first run")
	}
	// Due again: nothing changed.
	x.e.DB.Exec(ctx, `UPDATE cloud_subscriptions SET last_inventory_at = now() - interval '1 hour'`)
	collect(t, x)
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_inventory_runs WHERE status = 'ok' AND added = 0 AND changed = 0 AND removed = 0 AND resources = 4`); n != 1 {
		t.Fatal("second run")
	}
	// The storage account is gone and the PostgreSQL server changed: a
	// complete run marks the first deleted and the second changed.
	x.rec.Handle("POST", "/providers/Microsoft.ResourceGraph/resources", func(r *http.Request) (int, http.Header, []byte) {
		var b struct{ Subscriptions []string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Subscriptions[0] != prodSub {
			return 200, nil, []byte(`{"data":[]}`)
		}
		p1 := strings.Replace(string(read(t, td+"arg-inventory-1.json")), `"$skipToken":"cGFnZS0y",`, "", 1)
		var page struct{ Data []json.RawMessage }
		_ = json.Unmarshal([]byte(p1), &page)
		p2 := strings.Replace(string(read(t, td+"arg-inventory-2.json")), "Standard_D2ds_v5", "Standard_D4ds_v5", 1)
		var page2 struct{ Data []json.RawMessage }
		_ = json.Unmarshal([]byte(p2), &page2)
		out, _ := json.Marshal(map[string]any{"data": append(page.Data[:2], page2.Data...)})
		return 200, nil, out
	})
	x.e.DB.Exec(ctx, `UPDATE cloud_subscriptions SET last_inventory_at = now() - interval '1 hour'`)
	collect(t, x)
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_inventory_runs WHERE status = 'ok' AND removed = 1 AND changed = 1 AND resources = 3`); n != 1 {
		var s string
		x.e.DB.QueryRow(ctx, `SELECT json_agg(r)::text FROM cloud_inventory_runs r`).Scan(&s)
		t.Fatalf("third run: %s", s)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_resources WHERE name = 'stbatchexportneu' AND deleted_at IS NOT NULL`); n != 1 {
		t.Fatal("not marked deleted")
	}
	// A cut run removes nothing.
	x.e.DB.Exec(ctx, `INSERT INTO settings (key, value) VALUES ('clouds_collection', '{"max_resources": 1000}')`)
	x.svc.Settings.Forget()
	x.rec.File("POST", "/providers/Microsoft.ResourceGraph/resources", td+"arg-inventory-1.json")
	col := &Collector{Service: x.svc}
	conn, _ := LoadConnection(ctx, x.e.DB)
	var subID uuid.UUID
	x.e.DB.QueryRow(ctx, `SELECT id FROM cloud_subscriptions WHERE subscription_id = $1`, prodSub).Scan(&subID)
	if err := col.Collect(ctx, conn, subID, prodSub, 1); err != nil {
		t.Fatal(err)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_resources WHERE subscription_id = $1 AND deleted_at IS NULL`, subID); n != 3 {
		t.Fatalf("a cut run removed resources: %d live", n)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_subscriptions WHERE id = $1 AND last_inventory_status = 'partial'`, subID); n != 1 {
		t.Fatal("not partial")
	}
	// Three failed runs in a row: one cloud.collection_failed.
	x.rec.JSON("POST", "/providers/Microsoft.ResourceGraph/resources", 400, `{"error":{"code":"BadRequest","message":"broken"}}`)
	for i := 0; i < 4; i++ {
		if err := col.Collect(ctx, conn, subID, prodSub, 1000); err == nil {
			t.Fatal("no error")
		}
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM outbox WHERE event_type = 'cloud.collection_failed'`); n != 1 {
		t.Fatalf("collection_failed events: %d", n)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_resources WHERE subscription_id = $1 AND deleted_at IS NULL`, subID); n != 3 {
		t.Fatal("a failed run removed resources")
	}
}

func TestReadAPIScopeAndAKS(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	collect(t, x)
	ctx := context.Background()
	// An enrolled cluster whose nodes are in aks-prod-neu-01's node
	// resource group.
	var cl uuid.UUID
	if err := x.e.DB.QueryRow(ctx, `INSERT INTO clusters (name, labels, status) VALUES ('aks-prod', '{"env":"prod","team":"core"}', 'online') RETURNING id`).Scan(&cl); err != nil {
		t.Fatal(err)
	}
	if _, err := x.e.DB.Exec(ctx, `INSERT INTO nodes (cluster_id, name, provider_id, kubelet_version, region, zone, instance_type, cpu_capacity, mem_capacity,
		cpu_allocatable, mem_allocatable, roles, ready, seen_at) VALUES ($1, 'n0', $2, 'v1.31.4', 'northeurope', '1', 'Standard_D4s_v5', 4000, 0, 4000, 0, '{}', true, now())`,
		cl, "azure:///subscriptions/"+strings.ToUpper(prodSub)+"/resourceGroups/mc_rg-aks-prod_aks-prod-neu-01_northeurope/providers/Microsoft.Compute/virtualMachineScaleSets/aks-system/virtualMachines/0"); err != nil {
		t.Fatal(err)
	}
	prodViewer := x.e.Login(x.e.Principal("pv", "Member", "viewer@env=prod"))
	var list SubscriptionList
	if code := prodViewer.Do("GET", "/api/v1/clouds/azure/subscriptions", nil, &list); code != 200 || !list.Connected || len(list.Items) != 1 ||
		list.Items[0].SubscriptionID != prodSub || list.Items[0].Environment.Label != "Production" || list.Items[0].AKSInOlympos != 1 ||
		list.Items[0].AKSNotInOlympos != 1 || !contains(list.Items[0].Attention, AttentionAKSNotInOlympos) || list.KPIs.Resources != 4 {
		t.Fatalf("prod viewer: %d %+v", code, list)
	}
	// The banner: the write-capable role is on a resource group of prod,
	// which this viewer reads.
	if len(list.WriteRoles) != 1 {
		t.Fatalf("banner: %+v", list.WriteRoles)
	}
	var sv SubscriptionView
	if code := prodViewer.Do("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub, nil, &sv); code != 200 || len(sv.AKS) != 2 {
		t.Fatalf("%d %+v", code, sv)
	}
	for _, a := range sv.AKS {
		if a.Name == "aks-prod-neu-01" && (!a.InOlympos || a.OlymposCluster == nil || a.OlymposCluster.Name != "aks-prod") {
			t.Fatalf("match: %+v", a)
		}
		if a.Name == "aks-batch-neu" && (a.InOlympos || a.PastEndOfSupport == nil || !*a.PastEndOfSupport) {
			t.Fatalf("batch: %+v", a)
		}
	}
	// A viewer of the subscription who does not read the cluster sees that
	// it is in Olympos, not which cluster.
	subViewer := x.e.Login(x.e.Principal("sv", "Member", "viewer@olympos.io/subscription="+prodSub))
	var sv2 SubscriptionView
	if code := subViewer.Do("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub, nil, &sv2); code != 200 {
		t.Fatal(code)
	}
	for _, a := range sv2.AKS {
		if a.InOlympos && a.OlymposCluster != nil {
			t.Fatalf("cluster named to a reader outside its scope: %+v", a.OlymposCluster)
		}
	}
	var page struct {
		Items []ResourceView
		Total int
	}
	if code := subViewer.Do("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub+"/resources?type=Microsoft.ContainerService/managedClusters&sort=name&dir=desc", nil, &page); code != 200 ||
		page.Total != 2 || page.Items[0].Name != "aks-prod-neu-01" {
		t.Fatalf("%d %+v", code, page)
	}
	if code := subViewer.Do("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub+"/resources?page=0", nil, nil); code != 422 {
		t.Fatalf("page 0: %d", code)
	}
	// Out of scope: 404, never 403. A cluster-label grant covers no
	// subscription; the dev viewer sees dev only.
	devViewer := x.e.Login(x.e.Principal("dv", "Member", "viewer@env=dev"))
	team := x.e.Login(x.e.Principal("tm", "Member", "viewer@team=core"))
	for _, c := range []*apitest.Client{devViewer, team, subViewer} {
		for _, p := range []string{"/api/v1/clouds/azure/subscriptions/" + devSub, "/api/v1/clouds/azure/subscriptions/" + legacy + "/resources"} {
			if c == devViewer && strings.Contains(p, devSub) {
				continue
			}
			if code, _ := c.Raw("GET", p, nil); code != 404 {
				t.Errorf("%s: %d", p, code)
			}
		}
	}
	if code := team.Do("GET", "/api/v1/clouds/azure/subscriptions", nil, &list); code != 200 || len(list.Items) != 0 || len(list.WriteRoles) != 0 {
		t.Fatalf("team: %+v", list)
	}
	if code := devViewer.Do("GET", "/api/v1/clouds/azure/subscriptions", nil, &list); code != 200 || len(list.Items) != 1 || list.Items[0].SubscriptionID != devSub {
		t.Fatalf("dev: %+v", list)
	}
	// Untick prod: its data goes at once.
	if code := x.admin().Do("PATCH", "/api/v1/clouds/azure/subscriptions/"+prodSub, map[string]any{"monitored": false}, nil); code != 200 {
		t.Fatal(code)
	}
	if n := count(t, x.e.DB, `SELECT count(*) FROM cloud_resources r JOIN cloud_subscriptions s ON s.id = r.subscription_id WHERE s.subscription_id = $1`, prodSub); n != 0 {
		t.Fatalf("unticked subscription kept %d resources", n)
	}
	if code, _ := prodViewer.Raw("GET", "/api/v1/clouds/azure/subscriptions/"+prodSub, nil); code != 404 {
		t.Fatalf("unticked: %d", code)
	}
}

func TestSettingsAndDisconnect(t *testing.T) {
	x := newEnv(t)
	a := x.admin()
	var s SettingsView
	if code := a.Do("GET", "/api/v1/clouds/settings", nil, &s); code != 200 || s.InventoryIntervalMinutes != 15 || s.MaxResources != 50000 {
		t.Fatalf("%d %+v", code, s)
	}
	if code := a.Do("PUT", "/api/v1/clouds/settings", map[string]int{"inventory_interval_minutes": 4, "max_resources": 50000}, nil); code != 422 {
		t.Fatal(code)
	}
	if code := a.Do("PUT", "/api/v1/clouds/settings", map[string]int{"inventory_interval_minutes": 30, "max_resources": 200001}, nil); code != 422 {
		t.Fatal(code)
	}
	if code := a.Do("PUT", "/api/v1/clouds/settings", map[string]int{"inventory_interval_minutes": 30, "max_resources": 10000}, &s); code != 200 || s.InventoryIntervalMinutes != 30 {
		t.Fatal(code)
	}
	connect(t, x)
	collect(t, x)
	var st0 struct{ Azure struct{ Connected bool } }
	if code := x.e.Login(x.e.Principal("v0", "Member", "viewer@env=dev")).Do("GET", "/api/v1/clouds/status", nil, &st0); code != 200 || !st0.Azure.Connected {
		t.Fatalf("status: %d %+v", code, st0)
	}
	if code := a.Do("DELETE", "/api/v1/clouds/azure/connection", map[string]any{"confirm_tenant_id": "x"}, nil); code != 422 {
		t.Fatal(code)
	}
	if code := a.Do("DELETE", "/api/v1/clouds/azure/connection", map[string]any{"confirm_tenant_id": tenant}, nil); code != 204 {
		t.Fatal(code)
	}
	for _, tbl := range []string{"cloud_connections", "cloud_subscriptions", "cloud_resources", "cloud_inventory_runs"} {
		if n := count(t, x.e.DB, `SELECT count(*) FROM `+tbl); n != 0 {
			t.Fatalf("%s kept %d rows", tbl, n)
		}
	}
	var list SubscriptionList
	if code := a.Do("GET", "/api/v1/clouds/azure/subscriptions", nil, &list); code != 200 || list.Connected {
		t.Fatal(code)
	}
	var st struct{ Azure struct{ Connected bool } }
	viewer := x.e.Login(x.e.Principal("v", "Member", "viewer@env=dev"))
	if code := viewer.Do("GET", "/api/v1/clouds/status", nil, &st); code != 200 || st.Azure.Connected {
		t.Fatalf("status after disconnect: %d %+v", code, st)
	}
}

func TestMaintenance(t *testing.T) {
	x := newEnv(t)
	connect(t, x)
	collect(t, x)
	ctx := context.Background()
	x.e.DB.Exec(ctx, `UPDATE cloud_inventory_runs SET started_at = now() - interval '91 days'`)
	x.e.DB.Exec(ctx, `UPDATE cloud_resources SET deleted_at = now() - interval '91 days' WHERE name = 'stbatchexportneu'`)
	x.e.DB.Exec(ctx, `UPDATE cloud_subscriptions SET gone_at = now() - interval '91 days' WHERE subscription_id = $1`, legacy)
	m := &Maintenance{DB: x.e.DB, Log: x.svc.Log}
	if err := m.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if count(t, x.e.DB, `SELECT count(*) FROM cloud_inventory_runs`) != 0 || count(t, x.e.DB, `SELECT count(*) FROM cloud_resources`) != 3 ||
		count(t, x.e.DB, `SELECT count(*) FROM cloud_subscriptions`) != 2 {
		t.Fatal("retention")
	}
}
