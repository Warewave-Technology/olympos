package azure

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure/armtest"
)

const (
	oid     = "5b0f1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b"
	prodSub = "8f21a3d4-0000-4c1e-9a02-00000000c04a"
	rdPath  = "/subscriptions/" + prodSub + "/providers/Microsoft.Authorization/roleDefinitions/"
)

func reader(t *testing.T) (*Reader, *armtest.Recorder) {
	rec := armtest.New(t, oid)
	c := arm.New(arm.Options{Credential: &armtest.Credential{OID: oid, TID: testTenant}, Transport: rec, RetryDelay: time.Millisecond})
	c.SetObjectID(oid)
	return &Reader{C: c}, rec
}

func TestTenantAndSubscriptions(t *testing.T) {
	r, rec := reader(t)
	rec.File("GET", "/tenants", "testdata/tenants.json")
	rec.Handle("GET", "/subscriptions", func(req *http.Request) (int, http.Header, []byte) {
		f := "testdata/subscriptions-1.json"
		if req.URL.Query().Get("$skiptoken") != "" {
			f = "testdata/subscriptions-2.json"
		}
		return 200, nil, mustRead(t, f)
	})
	tn, err := r.Tenant(context.Background(), testTenant)
	if err != nil || tn.DefaultDomain != "contoso.onmicrosoft.com" || tn.DisplayName != "Contoso" {
		t.Fatalf("%+v %v", tn, err)
	}
	subs, err := r.Subscriptions(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range subs {
		names = append(names, s.DisplayName)
	}
	// The other tenant's subscription (a guest) is left out.
	if strings.Join(names, ",") != "contoso-prod-weu,contoso-dev,contoso-legacy" || subs[0].Tags["Env"] != "prod" || subs[2].State != "Warned" {
		t.Fatalf("%+v", subs)
	}
}

func roleDefs(t *testing.T, r *Reader, rec *armtest.Recorder) map[string]RoleDefinition {
	defs := map[string]RoleDefinition{}
	for f, g := range map[string]string{"reader": RoleReader, "security-reader": RoleSecurityReader, "cost-management-reader": RoleCostManagementReader,
		"contributor": "b24988ac-6180-42a0-ab88-20f7382dd24c", "custom-vm-operator": "c0ffee00-0000-4000-8000-000000000001"} {
		rec.File("GET", rdPath+g, "testdata/role-definition-"+f+".json")
		d, err := r.RoleDefinition(context.Background(), rdPath+g)
		if err != nil {
			t.Fatal(err)
		}
		defs[strings.ToLower(rdPath+g)] = d
	}
	return defs
}

// The self-check: the three read roles alone are not write-capable;
// Contributor (through a group, on a resource group) and a custom role
// with an action and a write data action are.
func TestSelfCheck(t *testing.T) {
	r, rec := reader(t)
	rec.File("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.Authorization/roleAssignments", "testdata/role-assignments-prod.json")
	as, err := r.RoleAssignments(context.Background(), prodSub)
	if err != nil || len(as) != 4 {
		t.Fatalf("%+v %v", as, err)
	}
	if !strings.Contains(rec.Calls()[0], "assignedTo%28%27"+oid+"%27%29") {
		t.Fatalf("filter: %v", rec.Calls())
	}
	defs := roleDefs(t, r, rec)

	roles, writes := Assess(prodSub, as[:3], defs)
	if roles != (Roles{Reader: true, SecurityReader: true, CostManagementReader: true}) || len(writes) != 0 {
		t.Fatalf("read roles: %+v %+v", roles, writes)
	}
	roles, writes = Assess(prodSub, as, defs)
	if roles != (Roles{Reader: true, SecurityReader: true, CostManagementReader: true}) || len(writes) != 1 ||
		writes[0].Role != "Contributor" || !strings.HasSuffix(writes[0].Scope, "/resourceGroups/rg-batch") || writes[0].Actions[0] != "*" {
		t.Fatalf("contributor: %+v %+v", roles, writes)
	}
	// Reader only.
	roles, _ = Assess(prodSub, as[:1], defs)
	if roles != (Roles{Reader: true}) {
		t.Fatalf("reader only: %+v", roles)
	}
	// A custom role: start is an action (restart is removed by its
	// notActions), and a blob write data action.
	custom := []Assignment{{RoleDefinitionID: rdPath + "c0ffee00-0000-4000-8000-000000000001", Scope: "/subscriptions/" + prodSub}}
	_, writes = Assess(prodSub, custom, defs)
	if len(writes) != 1 || strings.Join(writes[0].Actions, ",") != "Microsoft.Compute/virtualMachines/start/action,Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write" {
		t.Fatalf("custom: %+v", writes)
	}
}

func TestWriteActions(t *testing.T) {
	for _, c := range []struct {
		acts, nots []string
		want       int
	}{
		{[]string{"*/read"}, nil, 0},
		{[]string{"*"}, nil, 1},
		{[]string{"*"}, []string{"*"}, 0},
		{[]string{"*"}, []string{"*/write"}, 1},
		{[]string{"Microsoft.Support/*"}, nil, 1},
		{[]string{"Microsoft.Storage/storageAccounts/delete"}, nil, 1},
		{[]string{"Microsoft.Storage/*"}, []string{"microsoft.storage/*"}, 0},
		{[]string{"Microsoft.Storage/storageAccounts/listKeys/action"}, []string{"Microsoft.Storage/*/action"}, 0},
	} {
		d := RoleDefinition{Name: "c0ffee00-0000-4000-8000-00000000000f", Permissions: []Permission{{Actions: c.acts, NotActions: c.nots}}}
		if got := WriteActions(d); len(got) != c.want {
			t.Errorf("%v not %v: %v", c.acts, c.nots, got)
		}
	}
}

func TestInventory(t *testing.T) {
	r, rec := reader(t)
	rec.Handle("POST", "/providers/Microsoft.ResourceGraph/resources", func(req *http.Request) (int, http.Header, []byte) {
		var b struct {
			Subscriptions []string
			Query         string
			Options       map[string]any
		}
		_ = json.NewDecoder(req.Body).Decode(&b)
		if len(b.Subscriptions) != 1 || b.Subscriptions[0] != prodSub || !strings.Contains(b.Query, "resources") {
			t.Errorf("body %+v", b)
		}
		if b.Options["$skipToken"] == "cGFnZS0y" {
			return 200, nil, mustRead(t, "testdata/arg-inventory-2.json")
		}
		return 200, nil, mustRead(t, "testdata/arg-inventory-1.json")
	})
	var all []Resource
	trunc, err := r.Inventory(context.Background(), prodSub, 50000, func(p []Resource) error { all = append(all, p...); return nil })
	if err != nil || trunc || len(all) != 4 {
		t.Fatalf("%v %v %d", trunc, err, len(all))
	}
	aks := all[0].AKS
	if aks == nil || aks.Version != "1.31.4" || !aks.PrivateCluster || !aks.AzureRBAC || aks.LocalAccounts || aks.Nodes != 14 || len(aks.Pools) != 3 ||
		aks.NetworkPolicy != "cilium" || aks.UpgradeChannel != "patch" || aks.NodeResourceGroup != "MC_rg-aks-prod_aks-prod-neu-01_northeurope" {
		t.Fatalf("aks: %+v", aks)
	}
	if b := all[1].AKS; b == nil || b.PrivateCluster || !b.LocalAccounts || b.UpgradeChannel != "none" || b.Nodes != 6 {
		t.Fatalf("aks-batch: %+v", b)
	}
	stored, _ := json.Marshal(all)
	if strings.Contains(string(stored), "CANARY") {
		t.Fatalf("a property outside the positive list was kept: %s", stored)
	}
	if all[2].AKS != nil || all[2].Type != "microsoft.storage/storageaccounts" || all[2].Tags["owner"] != "data-team" || all[3].Location != "westeurope" {
		t.Fatalf("%+v", all[2:])
	}

	// The limit stops the read and says so.
	r2, rec2 := reader(t)
	rec2.File("POST", "/providers/Microsoft.ResourceGraph/resources", "testdata/arg-inventory-1.json")
	all = nil
	trunc, err = r2.Inventory(context.Background(), prodSub, 2, func(p []Resource) error { all = append(all, p...); return nil })
	if err != nil || !trunc || len(all) != 2 || len(rec2.Calls()) != 1 {
		t.Fatalf("limit: %v %v %d %v", trunc, err, len(all), rec2.Calls())
	}
}

func TestKubernetesVersionsAndEndOfSupport(t *testing.T) {
	r, rec := reader(t)
	rec.File("GET", "/subscriptions/"+prodSub+"/providers/Microsoft.ContainerService/locations/northeurope/kubernetesVersions", "testdata/kubernetes-versions-northeurope.json")
	v, err := r.KubernetesVersions(context.Background(), prodSub, "northeurope")
	if err != nil || len(v) != 4 {
		t.Fatalf("%v %v", v, err)
	}
	for _, c := range []struct {
		version, plan string
		past          bool
	}{
		{"1.31.4", "KubernetesOfficial", false},
		{"1.29.9", "KubernetesOfficial", true},
		{"1.33.0", "", true}, // preview only
		{"1.27.100", "AKSLongTermSupport", false},
		{"1.27.100", "KubernetesOfficial", true},
		{"1.30.10", "", false},
	} {
		if got := PastEndOfSupport(c.version, c.plan, v); got != c.past {
			t.Errorf("%s %s: %v", c.version, c.plan, got)
		}
	}
}

func TestNodeGroup(t *testing.T) {
	s, g, ok := NodeGroup("azure:///subscriptions/8F21A3D4-0000-4C1E-9A02-00000000C04A/resourceGroups/MC_rg-aks-prod_aks-prod-neu-01_northeurope/providers/Microsoft.Compute/virtualMachineScaleSets/aks-system-1/virtualMachines/0")
	if !ok || s != prodSub || g != "mc_rg-aks-prod_aks-prod-neu-01_northeurope" {
		t.Fatalf("%s %s %v", s, g, ok)
	}
	for _, bad := range []string{"", "aws:///eu-west-1a/i-0", "azure:///subscriptions/x/resourceGroups/y", "azure:///foo/bar/baz/qux", "kind://docker/x"} {
		if _, _, ok := NodeGroup(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// A service principal's /tenants answer may carry neither defaultDomain nor
// displayName (the v0.10.0-rc.1 lab test: tenantId, tenantCategory, id):
// the tenant is still found, with both empty.
func TestTenantWithoutDomain(t *testing.T) {
	r, rec := reader(t)
	rec.JSON("GET", "/tenants", 200, `{"value":[{"id":"/tenants/`+testTenant+`","tenantId":"`+testTenant+`","tenantCategory":"Home"}]}`)
	tn, err := r.Tenant(context.Background(), testTenant)
	if err != nil || tn.TenantID != testTenant || tn.DefaultDomain != "" || tn.DisplayName != "" {
		t.Fatalf("%+v %v", tn, err)
	}
	rec.JSON("GET", "/tenants", 200, `{"value":[{"tenantId":"`+testTenant+`","displayName":"Contoso Ltd"}]}`)
	if tn, err := r.Tenant(context.Background(), testTenant); err != nil || tn.DisplayName != "Contoso Ltd" {
		t.Fatalf("%+v %v", tn, err)
	}
}
