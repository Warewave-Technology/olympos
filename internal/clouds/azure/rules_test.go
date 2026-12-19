package azure

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const fxSub = "8f21a3d4-0000-4c1e-9a02-00000000c04a"

var fxNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// fixture is one input of a rule: a resource of the posture query, an AKS
// cluster of the inventory, or the subscription's role assignments and
// custom roles. prod marks a production subscription.
type fixture struct {
	typ   string // a posture resource type
	props string // its projected props
	aks   *AKSCluster
	as    []RoleAssignmentRow
	roles []CustomRole
	prod  bool
}

func (f fixture) eval(t *testing.T) []Finding {
	t.Helper()
	env := Env{SubscriptionID: fxSub, Prod: f.prod, Now: fxNow}
	switch {
	case f.aks != nil:
		return EvaluateAKS(*f.aks)
	case f.as != nil || f.roles != nil:
		return EvaluateAuthorization(env, f.as, f.roles)
	}
	r := PostureResource{ID: "/subscriptions/" + fxSub + "/resourcegroups/rg/providers/" + f.typ + "/res1", Name: "res1", Type: f.typ, Props: json.RawMessage(f.props)}
	out, err := EvaluateResource(env, r)
	if err != nil {
		t.Fatalf("%s: %v", f.typ, err)
	}
	return out
}

func has(fs []Finding, rule string) bool {
	for _, f := range fs {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func aks(mut func(*AKS)) *AKSCluster {
	f := false
	a := AKS{Version: "1.31.2", PrivateCluster: true, AzureRBAC: true, LocalAccounts: false, RBAC: true, NetworkPolicy: "calico",
		UpgradeChannel: "patch", PublicNetworkAccess: "Enabled", PastEndOfSupport: &f}
	mut(&a)
	return &AKSCluster{ID: "/subscriptions/" + fxSub + "/resourcegroups/rg/providers/microsoft.containerservice/managedclusters/aks1", Name: "aks1", AKS: a, InOlympos: true}
}

func ptr[T any](v T) *T { return &v }

const (
	stOK  = `{"allowBlobPublicAccess":false,"publicNetworkAccess":"Enabled","defaultAction":"Allow","allowSharedKeyAccess":false,"minimumTlsVersion":"TLS1_2"}`
	kvOK  = `{"publicNetworkAccess":"Disabled","defaultAction":"Deny","enablePurgeProtection":true,"enableSoftDelete":true,"enableRbacAuthorization":true}`
	pgOK  = `{"publicNetworkAccess":"Disabled","backupRetentionDays":7,"geoRedundantBackup":"Enabled","haMode":"ZoneRedundant"}`
	sqlOK = `{"publicNetworkAccess":"Disabled","minimalTlsVersion":"1.2"}`
)

func nsg(rules string) string { return `{"securityRules":` + rules + `}` }

func nsgRuleJSON(access, dir, proto, src, port string) string {
	return `{"name":"r","properties":{"access":"` + access + `","direction":"` + dir + `","protocol":"` + proto +
		`","sourceAddressPrefix":"` + src + `","destinationPortRange":"` + port + `"}}`
}

func assignment(role, principalType, scope string) RoleAssignmentRow {
	return RoleAssignmentRow{ID: scope + "/providers/microsoft.authorization/roleassignments/" + role[:8] + principalType,
		PrincipalType: principalType, PrincipalID: "11111111-2222-3333-4444-555555555555",
		RoleDefinitionID: "/subscriptions/" + fxSub + "/providers/microsoft.authorization/roledefinitions/" + role, Scope: scope}
}

var subScope = "/subscriptions/" + fxSub

// ruleFixtures holds a positive and a negative fixture for every Olympos
// rule (docs/design/clouds-azure.md › Tests).
var ruleFixtures = map[string]struct{ pos, neg fixture }{
	RuleAKSPublicAPI: {
		fixture{aks: aks(func(a *AKS) { a.PrivateCluster = false })},
		fixture{aks: aks(func(a *AKS) { a.PrivateCluster = false; a.AuthorizedIPRanges = 2 })},
	},
	RuleStoragePublicBlob: {
		fixture{typ: "microsoft.storage/storageaccounts", props: `{"allowBlobPublicAccess":true,"publicNetworkAccess":"Enabled","defaultAction":"Allow","allowSharedKeyAccess":false,"minimumTlsVersion":"TLS1_2"}`},
		fixture{typ: "microsoft.storage/storageaccounts", props: `{"allowBlobPublicAccess":true,"publicNetworkAccess":"Enabled","defaultAction":"Deny","allowSharedKeyAccess":false,"minimumTlsVersion":"TLS1_2"}`},
	},
	RuleKeyVaultPublic: {
		fixture{typ: "microsoft.keyvault/vaults", props: `{"publicNetworkAccess":"Enabled","defaultAction":"Allow","enablePurgeProtection":true,"enableRbacAuthorization":true}`},
		fixture{typ: "microsoft.keyvault/vaults", props: `{"publicNetworkAccess":"Enabled","defaultAction":"Deny","enablePurgeProtection":true,"enableRbacAuthorization":true}`},
	},
	RuleNSGOpenAdminPort: {
		fixture{typ: "microsoft.network/networksecuritygroups", props: nsg(`[` + nsgRuleJSON("Allow", "Inbound", "Tcp", "Internet", "3000-3400") + `]`)},
		fixture{typ: "microsoft.network/networksecuritygroups", props: nsg(`[` + nsgRuleJSON("Allow", "Inbound", "Tcp", "10.0.0.0/8", "22") + `,` +
			nsgRuleJSON("Deny", "Inbound", "*", "*", "*") + `,` + nsgRuleJSON("Allow", "Outbound", "*", "*", "22") + `,` +
			nsgRuleJSON("Allow", "Inbound", "Udp", "*", "3389") + `,` + nsgRuleJSON("Allow", "Inbound", "Tcp", "*", "443") + `]`)},
	},
	RuleVMPublicIP: {
		fixture{typ: "microsoft.network/networkinterfaces", props: `{"virtualMachine":"/subscriptions/` + fxSub + `/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1","ipConfigurations":[{"properties":{"publicIPAddress":{"id":"/subscriptions/x/pip1"}}}]}`},
		fixture{typ: "microsoft.network/networkinterfaces", props: `{"virtualMachine":"/subscriptions/` + fxSub + `/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1","ipConfigurations":[{"properties":{}}]}`},
	},
	RulePostgresPublic: {
		fixture{typ: "microsoft.dbforpostgresql/flexibleservers", props: `{"publicNetworkAccess":"Enabled","backupRetentionDays":7}`},
		fixture{typ: "microsoft.dbforpostgresql/flexibleservers", props: pgOK},
	},
	RuleSQLPublic: {
		fixture{typ: "microsoft.sql/servers", props: `{"publicNetworkAccess":"Enabled","minimalTlsVersion":"1.2"}`},
		fixture{typ: "microsoft.sql/servers", props: sqlOK},
	},
	RuleAKSEndOfSupport: {
		fixture{aks: aks(func(a *AKS) { a.PastEndOfSupport = ptr(true) })},
		fixture{aks: aks(func(a *AKS) { a.PastEndOfSupport = nil })},
	},
	RuleAKSLocalAccounts: {
		fixture{aks: aks(func(a *AKS) { a.LocalAccounts = true })},
		fixture{aks: aks(func(a *AKS) {})},
	},
	RuleAKSAzureRBACOff: {
		fixture{aks: aks(func(a *AKS) { a.AzureRBAC = false })},
		fixture{aks: aks(func(a *AKS) {})},
	},
	RuleAKSNoNetworkPolicy: {
		fixture{aks: aks(func(a *AKS) { a.NetworkPolicy = "" })},
		fixture{aks: aks(func(a *AKS) { a.NetworkPolicy = "azure" })},
	},
	RuleAKSNoAutoUpgrade: {
		fixture{aks: aks(func(a *AKS) { a.UpgradeChannel = "none" })},
		fixture{aks: aks(func(a *AKS) { a.UpgradeChannel = "stable" })},
	},
	RuleAKSNotInOlympos: {
		fixture{aks: func() *AKSCluster { c := aks(func(*AKS) {}); c.InOlympos = false; return c }()},
		fixture{aks: aks(func(*AKS) {})},
	},
	RuleStorageSharedKey: {
		fixture{typ: "microsoft.storage/storageaccounts", props: `{"allowBlobPublicAccess":false,"minimumTlsVersion":"TLS1_2"}`},
		fixture{typ: "microsoft.storage/storageaccounts", props: stOK},
	},
	RuleStorageMinTLS: {
		fixture{typ: "microsoft.storage/storageaccounts", props: `{"allowSharedKeyAccess":false,"minimumTlsVersion":"TLS1_0"}`},
		fixture{typ: "microsoft.storage/storageaccounts", props: stOK},
	},
	RuleKeyVaultPurge: {
		fixture{typ: "microsoft.keyvault/vaults", props: `{"publicNetworkAccess":"Disabled","enableRbacAuthorization":true}`},
		fixture{typ: "microsoft.keyvault/vaults", props: kvOK},
	},
	RuleKeyVaultSoftDelete: {
		fixture{typ: "microsoft.keyvault/vaults", props: `{"publicNetworkAccess":"Disabled","enableSoftDelete":false,"enablePurgeProtection":true}`},
		fixture{typ: "microsoft.keyvault/vaults", props: `{"publicNetworkAccess":"Disabled","enablePurgeProtection":true,"enableRbacAuthorization":true}`},
	},
	RuleKeyVaultPolicies: {
		fixture{typ: "microsoft.keyvault/vaults", props: `{"publicNetworkAccess":"Disabled","enablePurgeProtection":true,"enableRbacAuthorization":false}`},
		fixture{typ: "microsoft.keyvault/vaults", props: kvOK},
	},
	RulePostgresRetention: {
		fixture{typ: "microsoft.dbforpostgresql/flexibleservers", props: `{"publicNetworkAccess":"Disabled","backupRetentionDays":3}`},
		fixture{typ: "microsoft.dbforpostgresql/flexibleservers", props: pgOK},
	},
	RulePostgresGeoBackup: {
		fixture{typ: "microsoft.dbforpostgresql/flexibleservers", props: `{"publicNetworkAccess":"Disabled","geoRedundantBackup":"Disabled","haMode":"ZoneRedundant"}`, prod: true},
		fixture{typ: "microsoft.dbforpostgresql/flexibleservers", props: `{"publicNetworkAccess":"Disabled","geoRedundantBackup":"Disabled","haMode":"ZoneRedundant"}`, prod: false},
	},
	RulePostgresHA: {
		fixture{typ: "microsoft.dbforpostgresql/flexibleservers", props: `{"publicNetworkAccess":"Disabled","geoRedundantBackup":"Enabled","haMode":"Disabled"}`, prod: true},
		fixture{typ: "microsoft.dbforpostgresql/flexibleservers", props: pgOK, prod: true},
	},
	RuleSQLMinTLS: {
		fixture{typ: "microsoft.sql/servers", props: `{"publicNetworkAccess":"Disabled","minimalTlsVersion":"1.1"}`},
		fixture{typ: "microsoft.sql/servers", props: sqlOK},
	},
	RuleRBACOwners: {
		fixture{as: []RoleAssignmentRow{assignment(RoleOwner, "User", subScope), assignment(RoleOwner, "Group", subScope), assignment(RoleOwner, "ForeignGroup", subScope)}},
		fixture{as: []RoleAssignmentRow{assignment(RoleOwner, "User", subScope), assignment(RoleOwner, "Group", subScope), assignment(RoleOwner, "User", subScope+"/resourcegroups/rg")}},
	},
	RuleRBACPrivilegedSP: {
		fixture{as: []RoleAssignmentRow{assignment(RoleContributor, "ServicePrincipal", subScope)}},
		fixture{as: []RoleAssignmentRow{assignment(RoleContributor, "ServicePrincipal", subScope+"/resourcegroups/rg"), assignment(RoleContributor, "User", subScope)}},
	},
	RuleRBACWildcardRole: {
		fixture{roles: []CustomRole{{ID: "/subscriptions/" + fxSub + "/providers/microsoft.authorization/roledefinitions/r1", RoleName: "Ops", Permissions: []Permission{{Actions: []string{"*"}, NotActions: []string{"Microsoft.Authorization/*/Delete"}}}}}},
		fixture{roles: []CustomRole{{ID: "/subscriptions/" + fxSub + "/providers/microsoft.authorization/roledefinitions/r1", RoleName: "Ops", Permissions: []Permission{{Actions: []string{"Microsoft.Compute/*"}}}}}},
	},
	RuleUnattachedDisk: {
		fixture{typ: "microsoft.compute/disks", props: `{"diskState":"Unattached","diskSizeGB":128}`},
		fixture{typ: "microsoft.compute/disks", props: `{"diskState":"Attached","managedBy":"/subscriptions/x/vm1"}`},
	},
	RuleUnassociatedPublicIP: {
		fixture{typ: "microsoft.network/publicipaddresses", props: `{}`},
		fixture{typ: "microsoft.network/publicipaddresses", props: `{"ipConfiguration":"/subscriptions/x/nic1/ipConfigurations/c"}`},
	},
	RuleUnattachedNIC: {
		fixture{typ: "microsoft.network/networkinterfaces", props: `{"ipConfigurations":[]}`},
		fixture{typ: "microsoft.network/networkinterfaces", props: `{"privateEndpoint":"/subscriptions/x/pe1"}`},
	},
	RuleOldSnapshot: {
		fixture{typ: "microsoft.compute/snapshots", props: `{"timeCreated":"2026-01-02T00:00:00Z"}`},
		fixture{typ: "microsoft.compute/snapshots", props: `{"timeCreated":"2026-11-02T00:00:00Z"}`},
	},
	RuleStoppedVM: {
		fixture{typ: "microsoft.compute/virtualmachines", props: `{"powerState":"PowerState/stopped"}`},
		fixture{typ: "microsoft.compute/virtualmachines", props: `{"powerState":"PowerState/deallocated"}`},
	},
}

// TestRules: every rule fires on its positive fixture and not on its
// negative one, and every rule of the catalog has both.
func TestRules(t *testing.T) {
	for _, r := range Rules {
		if r.ID == RuleIdentityCanWrite {
			continue // TestIdentityCanWrite
		}
		fx, ok := ruleFixtures[r.ID]
		if !ok {
			t.Errorf("%s: no fixtures", r.ID)
			continue
		}
		if !has(fx.pos.eval(t), r.ID) {
			t.Errorf("%s: does not fire on its positive fixture", r.ID)
		}
		if has(fx.neg.eval(t), r.ID) {
			t.Errorf("%s: fires on its negative fixture", r.ID)
		}
	}
	for id := range ruleFixtures {
		if _, ok := RuleByID(id); !ok {
			t.Errorf("fixture for unknown rule %s", id)
		}
	}
}

// The catalog is well formed: ids are azure.<area>.<name>, severities are
// known, and every text is there.
func TestRuleCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules {
		if seen[r.ID] || !strings.HasPrefix(r.ID, "azure.") || strings.Count(r.ID, ".") != 2 {
			t.Errorf("%s: bad or repeated id", r.ID)
		}
		seen[r.ID] = true
		if r.Severity != SeverityHigh && r.Severity != SeverityMedium && r.Severity != SeverityLow {
			t.Errorf("%s: severity %q", r.ID, r.Severity)
		}
		if r.Title == "" || r.Remediation == "" || strings.HasSuffix(r.Title, ".") || !strings.HasSuffix(r.Remediation, ".") {
			t.Errorf("%s: title or remediation", r.ID)
		}
	}
	for g, r := range PolicyRules {
		if _, ok := RuleByID(r); !ok || len(g) != 36 || g != strings.ToLower(g) {
			t.Errorf("policy %s maps to %s", g, r)
		}
	}
}

func TestIdentityCanWrite(t *testing.T) {
	f := IdentityCanWrite(fxSub, []string{"Contributor"})
	if f.RuleID != RuleIdentityCanWrite || f.Severity != SeverityHigh || f.ResourceID != subScope || !strings.Contains(f.Title, "Contributor") {
		t.Fatalf("%+v", f)
	}
}

// The NSG rule names the ports, and finds them in ranges, lists and "*".
func TestNSGPorts(t *testing.T) {
	r := PostureResource{ID: subScope + "/resourcegroups/rg/providers/microsoft.network/networksecuritygroups/n", Name: "n", Type: "microsoft.network/networksecuritygroups",
		Props: json.RawMessage(nsg(`[{"properties":{"access":"Allow","direction":"Inbound","protocol":"*","sourceAddressPrefixes":["10.0.0.0/8","0.0.0.0/0"],"destinationPortRanges":["22","5000-6500"]}}]`))}
	fs, err := EvaluateResource(Env{SubscriptionID: fxSub, Now: fxNow}, r)
	if err != nil || len(fs) != 1 || fs[0].Title != "NSG opens port 22, 5432 and 6379 to the internet" || !fs[0].Exposed {
		t.Fatalf("%v %+v", err, fs)
	}
	r.Props = json.RawMessage(nsg(`[{"properties":{"access":"Allow","direction":"Inbound","protocol":"Tcp","sourceAddressPrefix":"*","destinationPortRange":"*"}}]`))
	fs, _ = EvaluateResource(Env{SubscriptionID: fxSub, Now: fxNow}, r)
	if len(fs) != 1 || fs[0].Title != "NSG opens port 22, 1433, 3306, 3389, 5432, 6379, 9200 and 27017 to the internet" {
		t.Fatalf("%+v", fs)
	}
}

// A public IP finding is on the VM, not on the network interface.
func TestVMPublicIPIsOnTheVM(t *testing.T) {
	fs := ruleFixtures[RuleVMPublicIP].pos.eval(t)
	for _, f := range fs {
		if f.RuleID == RuleVMPublicIP && (f.ResourceType != "microsoft.compute/virtualmachines" || f.ResourceName != "vm1" || !strings.HasSuffix(f.ResourceID, "/virtualmachines/vm1")) {
			t.Fatalf("%+v", f)
		}
	}
}

// Props that do not decode fail the resource, not silently pass it.
func TestBadProps(t *testing.T) {
	_, err := EvaluateResource(Env{SubscriptionID: fxSub}, PostureResource{Type: "microsoft.keyvault/vaults", Name: "kv", Props: json.RawMessage(`{"enablePurgeProtection":"yes"}`)})
	if err == nil {
		t.Fatal("decoded")
	}
}

// Merge: a Defender recommendation and a policy state that map to an
// Olympos rule join its finding with their labels; unmapped ones are
// their own findings; one source never appears twice.
func TestMerge(t *testing.T) {
	st := subScope + "/resourcegroups/rg/providers/microsoft.storage/storageaccounts/st1"
	kv := subScope + "/resourcegroups/rg/providers/microsoft.keyvault/vaults/kv1"
	ol := []Finding{olympos(RuleStorageSharedKey, st, "microsoft.storage/storageaccounts", "st1")}
	as := []Assessment{
		{Key: "a1", ResourceID: st, Title: "Storage accounts should prevent shared key access", Severity: "Medium", Policy: "/providers/microsoft.authorization/policydefinitions/8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54"},
		{Key: "a2", ResourceID: st, Title: "Some Defender check", Severity: "High"},
		{Key: "a3", ResourceID: kv, Title: "Purge", Severity: "Medium", Policy: "/providers/Microsoft.Authorization/policyDefinitions/0b60c0b2-2dc2-4e1c-b5c9-abbed971de53"},
	}
	ps := []PolicyState{
		{ResourceID: st, Definition: "8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54"},
		{ResourceID: st, Definition: "8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54"},
		{ResourceID: kv, Definition: "custom-tagging", Assignment: "tags"},
	}
	ad := []Advice{{ResourceID: kv, TypeID: "t1", Problem: "Enable logging", Impact: "Low"}}
	names := func(id string) (string, string) {
		if id == kv {
			return "microsoft.keyvault/vaults", "kv1"
		}
		return "", ""
	}
	fs := Merge(ol, as, ps, ad, names)
	got := map[string]Finding{}
	for _, f := range fs {
		got[f.ResourceID+" "+f.RuleID] = f
	}
	if len(fs) != 5 {
		t.Fatalf("%d findings: %+v", len(fs), fs)
	}
	if f := got[st+" "+RuleStorageSharedKey]; strings.Join(f.Sources, ",") != "defender,olympos,policy" {
		t.Errorf("shared key sources %v", f.Sources)
	}
	if f := got[st+" defender:a2"]; f.Severity != SeverityHigh || strings.Join(f.Sources, ",") != "defender" || f.ResourceName != "st1" {
		t.Errorf("unmapped defender %+v", f)
	}
	if f := got[kv+" "+RuleKeyVaultPurge]; f.Title != ruleByID[RuleKeyVaultPurge].Title || f.ResourceName != "kv1" || f.ResourceType != "microsoft.keyvault/vaults" || strings.Join(f.Sources, ",") != "defender" {
		t.Errorf("mapped defender only %+v", f)
	}
	if f := got[kv+" policy:custom-tagging"]; f.Severity != SeverityMedium || !strings.Contains(f.Title, "assignment tags") {
		t.Errorf("unmapped policy %+v", f)
	}
	if f := got[kv+" advisor:t1"]; f.Severity != SeverityLow || f.Title != "Enable logging" {
		t.Errorf("advisor %+v", f)
	}
}

// docs/clouds.md lists every Olympos rule.
func TestRulesDocumented(t *testing.T) {
	b, err := os.ReadFile("../../../docs/clouds.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range Rules {
		if !strings.Contains(string(b), "| `"+r.ID+"` | "+r.Severity+" | "+r.Title) {
			t.Errorf("docs/clouds.md does not list %s as in the catalog", r.ID)
		}
	}
}
