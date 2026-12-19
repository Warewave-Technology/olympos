package arm

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

// al is an Activity Log window as the collector writes it.
var al = ActivityLogFilter("2026-12-20T10:00:00Z", "2026-12-20T10:15:00Z")

const (
	sub  = "8f21a3d4-0000-4c1e-9a02-00000000c04a"
	oid  = "5b0f1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b"
	role = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
)

func req(t *testing.T, method, rawURL string, body string) *http.Request {
	t.Helper()
	var b io.Reader
	if body != "" {
		b = bytes.NewBufferString(body)
	}
	r, err := http.NewRequest(method, rawURL, b)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	return r
}

// TestAllowlist is the table of SPEC §22.3 and docs/security-model.md ›
// Clouds: every call Clouds makes in C1 to C3 is allowed, and everything else is
// refused before it is sent.
func TestAllowlist(t *testing.T) {
	base := "https://management.azure.com"
	allowed := []struct{ method, url, body string }{
		{"GET", base + "/tenants?api-version=2022-12-01", ""},
		{"GET", base + "/tenants?api-version=2022-12-01&%24skiptoken=abc", ""},
		{"GET", base + "/subscriptions?api-version=2022-12-01", ""},
		{"GET", base + "/subscriptions?api-version=2022-12-01&$skiptoken=eyJuZXh0IjoxfQ==", ""}, // gitleaks:allow (a paging token)
		{"GET", base + "/Subscriptions?api-version=2022-12-01", ""},
		{"GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=assignedTo('" + oid + "')", ""},
		{"GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&%24filter=assignedTo%28%27" + oid + "%27%29&%24skipToken=x1", ""},
		{"GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + role + "?api-version=2022-04-01", ""},
		{"GET", base + "/providers/Microsoft.Authorization/roleDefinitions/" + role + "?api-version=2022-04-01", ""},
		{"GET", base + "/providers/Microsoft.Management/managementGroups/mg-platform/providers/Microsoft.Authorization/roleDefinitions/" + role + "?api-version=2022-04-01", ""},
		{"GET", base + "/subscriptions/" + sub + "/providers/Microsoft.ContainerService/locations/northeurope/kubernetesVersions?api-version=2024-02-01", ""},
		{"POST", base + "/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01", `{"query":"resources"}`},
		{"GET", "https://management.azure.com:443/subscriptions?api-version=2022-12-01", ""},
		// C2.
		{"GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Security/pricings?api-version=2024-01-01", ""},
		{"GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=" + al, ""},
		{"GET", base + "/subscriptions/" + sub + "/providers/microsoft.insights/eventTypes/management/values?api-version=2015-04-01&%24filter=" + strings.ReplaceAll(al, " ", "+") + "&%24skiptoken=next1", ""},
		{"GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=eventTimestamp+ge+%272026-12-20T10%3A00%3A00.123Z%27+and+eventTimestamp+le+%272026-12-20T10%3A15%3A00Z%27", ""},
		// C3.
		{"POST", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/query?api-version=2025-03-01", `{"type":"ActualCost"}`},
		{"POST", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/query?api-version=2025-03-01&$skiptoken=AQAAAA", `{"type":"ActualCost"}`},
		{"POST", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/forecast?api-version=2025-03-01", `{"type":"ActualCost"}`},
		{"GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Consumption/budgets?api-version=2024-08-01", ""},
	}
	for _, c := range allowed {
		if err := Check(req(t, c.method, c.url, c.body), oid); err != nil {
			t.Errorf("%s %s: refused: %v", c.method, c.url, err)
		}
	}

	refused := []struct{ why, method, url, body string }{
		// Scheme, host, port, user info, fragment.
		{"http", "GET", "http://management.azure.com/subscriptions?api-version=2022-12-01", ""},
		{"other host", "GET", "https://management.azure.com.evil.example/subscriptions?api-version=2022-12-01", ""},
		{"graph", "GET", "https://graph.microsoft.com/v1.0/me", ""},
		{"china", "GET", "https://management.chinacloudapi.cn/subscriptions?api-version=2022-12-01", ""},
		{"port", "GET", "https://management.azure.com:8443/subscriptions?api-version=2022-12-01", ""},
		{"user info", "GET", "https://x:y@management.azure.com/subscriptions?api-version=2022-12-01", ""},
		{"fragment", "GET", "https://management.azure.com/subscriptions?api-version=2022-12-01#f", ""},
		// Writes and actions.
		{"PUT", "PUT", base + "/subscriptions/" + sub + "/resourceGroups/rg?api-version=2022-12-01", "{}"},
		{"PATCH", "PATCH", base + "/subscriptions?api-version=2022-12-01", "{}"},
		{"DELETE", "DELETE", base + "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + role + "?api-version=2022-04-01", ""},
		{"HEAD", "HEAD", base + "/subscriptions?api-version=2022-12-01", ""},
		{"OPTIONS", "OPTIONS", base + "/subscriptions?api-version=2022-12-01", ""},
		{"POST to a GET row", "POST", base + "/subscriptions?api-version=2022-12-01", "{}"},
		{"GET on the ARG row", "GET", base + "/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01", ""},
		{"listKeys", "POST", base + "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st/listKeys?api-version=2023-01-01", ""},
		{"listkeys lower", "GET", base + "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st/listkeys?api-version=2023-01-01", ""},
		{"LISTSECRETS", "POST", base + "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.Web/sites/app/config/appsettings/LISTSECRETS?api-version=2023-01-01", ""},
		{"listClusterAdminCredential", "POST", base + "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/aks/listClusterAdminCredential?api-version=2024-02-01", ""},
		{"list segment first", "GET", base + "/listSubscriptions?api-version=2022-12-01", ""},
		{"list segment in a name", "GET", base + "/providers/Microsoft.Management/managementGroups/listy/providers/Microsoft.Authorization/roleDefinitions/" + role + "?api-version=2022-04-01", ""},
		{"accessProfiles GET", "GET", base + "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/aks/accessProfiles/clusterAdmin?api-version=2020-01-01", ""},
		{"any other GET", "GET", base + "/subscriptions/" + sub + "/resourceGroups?api-version=2022-12-01", ""},
		{"a resource GET", "GET", base + "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.Web/sites/app/config/web?api-version=2023-01-01", ""},
		// C3 rows, refused shapes.
		{"cost query wrong version", "POST", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/query?api-version=2023-11-01", "{}"},
		{"cost query GET", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/query?api-version=2025-03-01", ""},
		{"cost query empty", "POST", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/query?api-version=2025-03-01", ""},
		{"cost query at a resource group", "POST", base + "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.CostManagement/query?api-version=2025-03-01", "{}"},
		{"cost query at the billing account", "POST", base + "/providers/Microsoft.Billing/billingAccounts/1/providers/Microsoft.CostManagement/query?api-version=2025-03-01", "{}"},
		{"cost query with a filter", "POST", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/query?api-version=2025-03-01&$filter=x", "{}"},
		{"forecast with a skiptoken", "POST", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/forecast?api-version=2025-03-01&$skiptoken=a", "{}"},
		{"exports", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.CostManagement/exports?api-version=2025-03-01", ""},
		{"a budget PUT", "PUT", base + "/subscriptions/" + sub + "/providers/Microsoft.Consumption/budgets/b1?api-version=2024-08-01", "{}"},
		{"one budget", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Consumption/budgets/b1?api-version=2024-08-01", ""},
		{"budgets wrong version", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Consumption/budgets?api-version=2023-05-01", ""},
		{"usage details", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Consumption/usageDetails?api-version=2024-08-01", ""},
		// C2 rows, refused shapes.
		{"one pricing", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Security/pricings/VirtualMachines?api-version=2024-01-01", ""},
		{"pricings wrong version", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Security/pricings?api-version=2023-01-01", ""},
		{"pricings with a filter", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Security/pricings?api-version=2024-01-01&$filter=x", ""},
		{"security assessments GET", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Security/assessments?api-version=2021-06-01", ""},
		{"activity log without a filter", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01", ""},
		{"activity log with $select", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=" + al + "&$select=caller", ""},
		{"activity log filter by caller", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=" + al + " and caller eq 'x'", ""},
		{"activity log filter on a resource group", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=" + al + " and resourceGroupName eq 'rg'", ""},
		{"activity log one-sided filter", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=eventTimestamp ge '2026-12-20T10:00:00Z'", ""},
		{"activity log local time", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=eventTimestamp ge '2026-12-20T10:00:00+01:00' and eventTimestamp le '2026-12-20T11:00:00+01:00'", ""},
		{"activity log at tenant", "GET", base + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=" + al, ""},
		{"activity log wrong version", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2017-03-01-preview&$filter=" + al, ""},
		{"diagnostic settings", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview", ""},
		// Path shape.
		{"encoded slash", "GET", base + "/subscriptions%2F" + sub + "?api-version=2022-12-01", ""},
		{"encoded letter", "GET", base + "/%73ubscriptions?api-version=2022-12-01", ""},
		{"dot dot", "GET", base + "/subscriptions/" + sub + "/../tenants?api-version=2022-12-01", ""},
		{"dot", "GET", base + "/subscriptions/./?api-version=2022-12-01", ""},
		{"empty segment", "GET", base + "//subscriptions?api-version=2022-12-01", ""},
		{"trailing slash", "GET", base + "/subscriptions/?api-version=2022-12-01", ""},
		{"no path", "GET", base + "?api-version=2022-12-01", ""},
		{"bad guid", "GET", base + "/subscriptions/not-a-guid/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=assignedTo('" + oid + "')", ""},
		{"bad location", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.ContainerService/locations/North_Europe/kubernetesVersions?api-version=2024-02-01", ""},
		// Query.
		{"no api-version", "GET", base + "/subscriptions", ""},
		{"wrong api-version", "GET", base + "/subscriptions?api-version=2016-06-01", ""},
		{"two api-versions", "GET", base + "/subscriptions?api-version=2022-12-01&api-version=2022-12-01", ""},
		{"extra parameter", "GET", base + "/subscriptions?api-version=2022-12-01&$expand=x", ""},
		{"filter on a row without it", "GET", base + "/subscriptions?api-version=2022-12-01&$filter=x", ""},
		{"two skiptokens", "GET", base + "/subscriptions?api-version=2022-12-01&$skiptoken=a&$skipToken=b", ""},
		{"long skiptoken", "GET", base + "/subscriptions?api-version=2022-12-01&$skiptoken=" + strings.Repeat("a", 4097), ""},
		{"control char in skiptoken", "GET", base + "/subscriptions?api-version=2022-12-01&$skiptoken=a%0Ab", ""},
		{"assignedTo another object", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=assignedTo('" + role + "')", ""},
		{"no filter", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01", ""},
		{"atScope filter", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()", ""},
		{"filter with more", "GET", base + "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=assignedTo('" + oid + "')+or+true", ""},
		{"bad query encoding", "GET", base + "/subscriptions?api-version=2022-12-01&a=%zz", ""},
		// Bodies.
		{"body on GET", "GET", base + "/subscriptions?api-version=2022-12-01", "{}"},
		{"empty POST", "POST", base + "/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01", ""},
		{"huge POST", "POST", base + "/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01", strings.Repeat("x", 64<<10+1)},
	}
	for _, c := range refused {
		if err := Check(req(t, c.method, c.url, c.body), oid); err == nil {
			t.Errorf("%s: %s %s: allowed", c.why, c.method, c.url)
		}
	}
}

// Without the identity's own object ID, the role assignments read is
// refused: the self-check reads only its own assignments.
func TestAllowlistRoleAssignmentsNeedOwnObjectID(t *testing.T) {
	r := req(t, "GET", "https://management.azure.com/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=assignedTo('"+oid+"')", "")
	if err := Check(r, ""); err == nil {
		t.Fatal("allowed without an object ID")
	}
}

// A Host header other than the URL's is refused.
func TestAllowlistHostHeader(t *testing.T) {
	r := req(t, "GET", "https://management.azure.com/subscriptions?api-version=2022-12-01", "")
	r.Host = "evil.example"
	if err := Check(r, oid); err == nil {
		t.Fatal("allowed with another Host")
	}
}

// Every path segment that starts with "list", in any case, is refused, at
// every position.
func TestAllowlistListSegments(t *testing.T) {
	for _, seg := range []string{"list", "List", "LIST", "listKeys", "lIsTsEcReTs", "listConnectionStrings", "listCredentials", "listAdminCredentials", "listAccountSas"} {
		for _, path := range []string{
			"/" + seg,
			"/subscriptions/" + sub + "/" + seg,
			"/subscriptions/" + seg + "/providers/Microsoft.Authorization/roleAssignments",
			"/providers/Microsoft.ResourceGraph/" + seg,
		} {
			for _, m := range []string{"GET", "POST"} {
				body := ""
				if m == "POST" {
					body = "{}"
				}
				r := req(t, m, "https://management.azure.com"+path+"?api-version=2022-12-01", body)
				err := Check(r, oid)
				if err == nil || !strings.Contains(err.Error(), "list") {
					t.Errorf("%s %s: %v", m, path, err)
				}
			}
		}
	}
}
