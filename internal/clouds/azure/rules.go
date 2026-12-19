package azure

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The Olympos rules of Clouds (SPEC §22.6, docs/clouds.md › Security). Each
// runs on what the posture queries project, never on anything else, and has
// a positive and a negative fixture in rules_test.go.

// Severities.
const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
)

// Sources of a finding.
const (
	SourceOlympos  = "olympos"
	SourceDefender = "defender"
	SourcePolicy   = "policy"
	SourceAdvisor  = "advisor"
)

// Rule is an Olympos rule.
type Rule struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Remediation string `json:"remediation"`
	// Exposed: the finding means the resource is reachable from the
	// internet (the overview's exposed endpoints).
	Exposed bool `json:"exposed"`
	// Prod: the rule runs only on production subscriptions.
	Prod bool `json:"prod,omitempty"`
}

// Rule IDs.
const (
	RuleAKSPublicAPI         = "azure.aks.public_api_server"
	RuleStoragePublicBlob    = "azure.storage.public_blob_access"
	RuleKeyVaultPublic       = "azure.keyvault.public_network"
	RuleNSGOpenAdminPort     = "azure.network.nsg_open_admin_port"
	RuleVMPublicIP           = "azure.network.vm_public_ip"
	RulePostgresPublic       = "azure.postgresql.public_network"
	RuleSQLPublic            = "azure.sql.public_network"
	RuleAKSEndOfSupport      = "azure.aks.past_end_of_support"
	RuleAKSLocalAccounts     = "azure.aks.local_accounts"
	RuleAKSAzureRBACOff      = "azure.aks.azure_rbac_off"
	RuleAKSNoNetworkPolicy   = "azure.aks.no_network_policy"
	RuleAKSNoAutoUpgrade     = "azure.aks.no_auto_upgrade"
	RuleAKSNotInOlympos      = "azure.aks.not_in_olympos"
	RuleStorageSharedKey     = "azure.storage.shared_key_access"
	RuleStorageMinTLS        = "azure.storage.min_tls"
	RuleKeyVaultPurge        = "azure.keyvault.purge_protection_off"
	RuleKeyVaultSoftDelete   = "azure.keyvault.soft_delete_off"
	RuleKeyVaultPolicies     = "azure.keyvault.access_policies"
	RulePostgresRetention    = "azure.postgresql.backup_retention"
	RulePostgresGeoBackup    = "azure.postgresql.geo_backup_off"
	RulePostgresHA           = "azure.postgresql.ha_off"
	RuleSQLMinTLS            = "azure.sql.min_tls"
	RuleRBACOwners           = "azure.rbac.too_many_owners"
	RuleRBACPrivilegedSP     = "azure.rbac.privileged_service_principal"
	RuleRBACWildcardRole     = "azure.rbac.custom_role_wildcard"
	RuleIdentityCanWrite     = "azure.clouds.identity_can_write"
	RuleUnattachedDisk       = "azure.hygiene.unattached_disk"
	RuleUnassociatedPublicIP = "azure.hygiene.unassociated_public_ip"
	RuleUnattachedNIC        = "azure.hygiene.unattached_nic"
	RuleOldSnapshot          = "azure.hygiene.old_snapshot"
	RuleStoppedVM            = "azure.hygiene.stopped_allocated_vm"
)

// MaxOwners is how many Owners at subscription scope are fine.
const MaxOwners = 2

// SnapshotAge is when a snapshot counts as old.
const SnapshotAge = 180 * 24 * time.Hour

// AdminPorts are the ports an NSG must not open to the internet.
var AdminPorts = []int{22, 3389, 5432, 1433, 3306, 6379, 9200, 27017}

// Rules is the catalog, in the order the docs list them.
var Rules = []Rule{
	{RuleAKSPublicAPI, SeverityHigh, "AKS API server is public with no authorized IP ranges", "Make the cluster private, or set authorized IP ranges on the API server.", true, false},
	{RuleStoragePublicBlob, SeverityHigh, "Storage account allows anonymous blob access and is reachable from the internet", "Set allowBlobPublicAccess to false, or restrict the account's network access.", true, false},
	{RuleKeyVaultPublic, SeverityHigh, "Key Vault is reachable from the internet with no firewall", "Disable public network access, or set the firewall's default action to Deny.", true, false},
	{RuleNSGOpenAdminPort, SeverityHigh, "NSG opens an administration or database port to the internet", "Remove the inbound rule, or restrict its source to known addresses.", true, false},
	{RuleVMPublicIP, SeverityMedium, "Virtual machine has a public IP address", "Remove the public IP and reach the VM through Bastion or a private network.", true, false},
	{RulePostgresPublic, SeverityMedium, "PostgreSQL flexible server allows public network access", "Use private access (VNet integration or private endpoints).", true, false},
	{RuleSQLPublic, SeverityMedium, "Azure SQL server allows public network access", "Disable public network access and use private endpoints.", true, false},
	{RuleAKSEndOfSupport, SeverityHigh, "AKS cluster runs a Kubernetes version past its end of support", "Upgrade the cluster to a supported minor version.", false, false},
	{RuleAKSLocalAccounts, SeverityMedium, "AKS cluster has local accounts enabled", "Disable local accounts and sign in with Microsoft Entra ID.", false, false},
	{RuleAKSAzureRBACOff, SeverityMedium, "AKS cluster does not use Azure RBAC for Kubernetes authorization", "Enable Azure RBAC for Kubernetes authorization.", false, false},
	{RuleAKSNoNetworkPolicy, SeverityMedium, "AKS cluster has no network policy engine", "Enable a network policy engine (Azure, Calico or Cilium).", false, false},
	{RuleAKSNoAutoUpgrade, SeverityLow, "AKS cluster has no automatic upgrade channel", "Set an automatic upgrade channel such as patch or stable.", false, false},
	{RuleAKSNotInOlympos, SeverityMedium, "AKS cluster is not in Olympos", "Add the cluster to Olympos.", false, false},
	{RuleStorageSharedKey, SeverityMedium, "Storage account allows shared key access", "Set allowSharedKeyAccess to false and use Microsoft Entra ID.", false, false},
	{RuleStorageMinTLS, SeverityMedium, "Storage account accepts TLS older than 1.2", "Set the minimum TLS version to 1.2.", false, false},
	{RuleKeyVaultPurge, SeverityMedium, "Key Vault has purge protection off", "Enable purge protection.", false, false},
	{RuleKeyVaultSoftDelete, SeverityMedium, "Key Vault has soft delete off", "Enable soft delete.", false, false},
	{RuleKeyVaultPolicies, SeverityLow, "Key Vault uses access policies instead of Azure RBAC", "Switch the vault to the Azure RBAC permission model.", false, false},
	{RulePostgresRetention, SeverityMedium, "PostgreSQL flexible server keeps backups for less than 7 days", "Set the backup retention to 7 days or more.", false, false},
	{RulePostgresGeoBackup, SeverityMedium, "Production PostgreSQL flexible server has no geo-redundant backup", "Enable geo-redundant backup (set when the server is created).", false, true},
	{RulePostgresHA, SeverityLow, "Production PostgreSQL flexible server has no high availability", "Enable zone-redundant or same-zone high availability.", false, true},
	{RuleSQLMinTLS, SeverityMedium, "Azure SQL server accepts TLS older than 1.2", "Set the minimal TLS version to 1.2.", false, false},
	{RuleRBACOwners, SeverityMedium, "More than 2 Owners at subscription scope", "Keep at most 2 Owners at subscription scope; use narrower roles for the rest.", false, false},
	{RuleRBACPrivilegedSP, SeverityHigh, "Service principal is Owner or Contributor at subscription scope", "Give the service principal a narrower role or a narrower scope.", false, false},
	{RuleRBACWildcardRole, SeverityHigh, "Custom role allows every action (*)", "Replace the wildcard with the actions the role needs.", false, false},
	{RuleIdentityCanWrite, SeverityHigh, "The Clouds identity can change this subscription", "Assign the Clouds identity Reader, Security Reader and Cost Management Reader only.", false, false},
	{RuleUnattachedDisk, SeverityLow, "Managed disk is not attached", "Delete the disk, or snapshot it first if it is needed.", false, false},
	{RuleUnassociatedPublicIP, SeverityLow, "Public IP address is not associated", "Delete the public IP address.", false, false},
	{RuleUnattachedNIC, SeverityLow, "Network interface is not attached", "Delete the network interface.", false, false},
	{RuleOldSnapshot, SeverityLow, "Snapshot is older than 180 days", "Delete the snapshot if it is no longer needed.", false, false},
	{RuleStoppedVM, SeverityLow, "Virtual machine is stopped but still allocated (and billed)", "Deallocate the VM, or delete it.", false, false},
}

var ruleByID = func() map[string]Rule {
	m := map[string]Rule{}
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// RuleByID finds an Olympos rule.
func RuleByID(id string) (Rule, bool) { r, ok := ruleByID[id]; return r, ok }

// Finding is one finding on one resource, before it is stored.
type Finding struct {
	ResourceID   string
	ResourceType string
	ResourceName string
	RuleID       string
	Severity     string
	Title        string
	Remediation  string
	Exposed      bool
	Sources      []string
}

func olympos(id, resourceID, resourceType, name string) Finding {
	r := ruleByID[id]
	return Finding{ResourceID: resourceID, ResourceType: resourceType, ResourceName: name, RuleID: r.ID, Severity: r.Severity,
		Title: r.Title, Remediation: r.Remediation, Exposed: r.Exposed, Sources: []string{SourceOlympos}}
}

// Env is what the rules know of the subscription.
type Env struct {
	SubscriptionID string
	Prod           bool
	Now            time.Time
}

// The decoded projections of postureQuery.
type storageProps struct {
	AllowBlobPublicAccess *bool  `json:"allowBlobPublicAccess"`
	PublicNetworkAccess   string `json:"publicNetworkAccess"`
	DefaultAction         string `json:"defaultAction"`
	AllowSharedKeyAccess  *bool  `json:"allowSharedKeyAccess"`
	MinimumTLSVersion     string `json:"minimumTlsVersion"`
}

type vaultProps struct {
	PublicNetworkAccess     string `json:"publicNetworkAccess"`
	DefaultAction           string `json:"defaultAction"`
	EnablePurgeProtection   *bool  `json:"enablePurgeProtection"`
	EnableSoftDelete        *bool  `json:"enableSoftDelete"`
	EnableRBACAuthorization *bool  `json:"enableRbacAuthorization"`
}

type nsgRule struct {
	Name       string `json:"name"`
	Properties struct {
		Access                string   `json:"access"`
		Direction             string   `json:"direction"`
		Protocol              string   `json:"protocol"`
		SourceAddressPrefix   string   `json:"sourceAddressPrefix"`
		SourceAddressPrefixes []string `json:"sourceAddressPrefixes"`
		DestinationPortRange  string   `json:"destinationPortRange"`
		DestinationPortRanges []string `json:"destinationPortRanges"`
	} `json:"properties"`
}

type nsgProps struct {
	SecurityRules []nsgRule `json:"securityRules"`
}

type nicProps struct {
	VirtualMachine   string `json:"virtualMachine"`
	PrivateEndpoint  string `json:"privateEndpoint"`
	IPConfigurations []struct {
		Properties struct {
			PublicIPAddress *struct {
				ID string `json:"id"`
			} `json:"publicIPAddress"`
		} `json:"properties"`
	} `json:"ipConfigurations"`
}

type publicIPProps struct {
	IPConfiguration string `json:"ipConfiguration"`
	NATGateway      string `json:"natGateway"`
}

type diskProps struct {
	DiskState string `json:"diskState"`
	ManagedBy string `json:"managedBy"`
}

type snapshotProps struct {
	TimeCreated time.Time `json:"timeCreated"`
}

type vmProps struct {
	PowerState string `json:"powerState"`
}

type postgresProps struct {
	PublicNetworkAccess string `json:"publicNetworkAccess"`
	BackupRetentionDays *int   `json:"backupRetentionDays"`
	GeoRedundantBackup  string `json:"geoRedundantBackup"`
	HAMode              string `json:"haMode"`
}

type sqlProps struct {
	PublicNetworkAccess string `json:"publicNetworkAccess"`
	MinimalTLSVersion   string `json:"minimalTlsVersion"`
}

func decode(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, v)
}

// public reports whether a resource's public network access is on: Azure
// treats an empty value as enabled.
func public(publicNetworkAccess string) bool {
	return !strings.EqualFold(publicNetworkAccess, "Disabled")
}

// EvaluateResource runs the Olympos rules on one resource of the posture
// query.
func EvaluateResource(env Env, r PostureResource) ([]Finding, error) {
	var out []Finding
	add := func(id string) { out = append(out, olympos(id, r.ID, r.Type, r.Name)) }
	switch r.Type {
	case "microsoft.storage/storageaccounts":
		var p storageProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("storage account %s: %w", r.Name, err)
		}
		if p.AllowBlobPublicAccess != nil && *p.AllowBlobPublicAccess && public(p.PublicNetworkAccess) && !strings.EqualFold(p.DefaultAction, "Deny") {
			add(RuleStoragePublicBlob)
		}
		if p.AllowSharedKeyAccess == nil || *p.AllowSharedKeyAccess {
			add(RuleStorageSharedKey)
		}
		if !tls12(p.MinimumTLSVersion) {
			add(RuleStorageMinTLS)
		}
	case "microsoft.keyvault/vaults":
		var p vaultProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("key vault %s: %w", r.Name, err)
		}
		if public(p.PublicNetworkAccess) && !strings.EqualFold(p.DefaultAction, "Deny") {
			add(RuleKeyVaultPublic)
		}
		if p.EnablePurgeProtection == nil || !*p.EnablePurgeProtection {
			add(RuleKeyVaultPurge)
		}
		if p.EnableSoftDelete != nil && !*p.EnableSoftDelete {
			add(RuleKeyVaultSoftDelete)
		}
		if p.EnableRBACAuthorization == nil || !*p.EnableRBACAuthorization {
			add(RuleKeyVaultPolicies)
		}
	case "microsoft.network/networksecuritygroups":
		var p nsgProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("NSG %s: %w", r.Name, err)
		}
		if ports := openAdminPorts(p.SecurityRules); len(ports) > 0 {
			f := olympos(RuleNSGOpenAdminPort, r.ID, r.Type, r.Name)
			f.Title = "NSG opens port " + joinPorts(ports) + " to the internet"
			out = append(out, f)
		}
	case "microsoft.network/networkinterfaces":
		var p nicProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("network interface %s: %w", r.Name, err)
		}
		vm := strings.ToLower(p.VirtualMachine)
		if vm == "" && p.PrivateEndpoint == "" {
			add(RuleUnattachedNIC)
		}
		if vm != "" && inSubscription(vm, env.SubscriptionID) {
			for _, c := range p.IPConfigurations {
				if c.Properties.PublicIPAddress != nil && c.Properties.PublicIPAddress.ID != "" {
					out = append(out, olympos(RuleVMPublicIP, vm, "microsoft.compute/virtualmachines", lastSegment(vm)))
					break
				}
			}
		}
	case "microsoft.network/publicipaddresses":
		var p publicIPProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("public IP %s: %w", r.Name, err)
		}
		if p.IPConfiguration == "" && p.NATGateway == "" {
			add(RuleUnassociatedPublicIP)
		}
	case "microsoft.compute/disks":
		var p diskProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("disk %s: %w", r.Name, err)
		}
		if strings.EqualFold(p.DiskState, "Unattached") && p.ManagedBy == "" {
			add(RuleUnattachedDisk)
		}
	case "microsoft.compute/snapshots":
		var p snapshotProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("snapshot %s: %w", r.Name, err)
		}
		if !p.TimeCreated.IsZero() && env.Now.Sub(p.TimeCreated) > SnapshotAge {
			add(RuleOldSnapshot)
		}
	case "microsoft.compute/virtualmachines":
		var p vmProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("virtual machine %s: %w", r.Name, err)
		}
		if strings.EqualFold(p.PowerState, "PowerState/stopped") {
			add(RuleStoppedVM)
		}
	case "microsoft.dbforpostgresql/flexibleservers":
		var p postgresProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("PostgreSQL server %s: %w", r.Name, err)
		}
		if strings.EqualFold(p.PublicNetworkAccess, "Enabled") {
			add(RulePostgresPublic)
		}
		if p.BackupRetentionDays != nil && *p.BackupRetentionDays < 7 {
			add(RulePostgresRetention)
		}
		if env.Prod && !strings.EqualFold(p.GeoRedundantBackup, "Enabled") {
			add(RulePostgresGeoBackup)
		}
		if env.Prod && (p.HAMode == "" || strings.EqualFold(p.HAMode, "Disabled")) {
			add(RulePostgresHA)
		}
	case "microsoft.sql/servers":
		var p sqlProps
		if err := decode(r.Props, &p); err != nil {
			return nil, fmt.Errorf("SQL server %s: %w", r.Name, err)
		}
		if public(p.PublicNetworkAccess) {
			add(RuleSQLPublic)
		}
		if !tls12(p.MinimalTLSVersion) {
			add(RuleSQLMinTLS)
		}
	}
	return out, nil
}

// tls12 reports whether a minimum TLS version is 1.2 or later. Storage
// writes TLS1_2, SQL 1.2; an empty value means the old default (1.0).
func tls12(v string) bool {
	v = strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(strings.ToUpper(v), "TLS"), "_", "."))
	switch v {
	case "1.2", "1.3":
		return true
	}
	return false
}

func lastSegment(id string) string {
	if i := strings.LastIndex(id, "/"); i >= 0 {
		return id[i+1:]
	}
	return id
}

// internetSources are the source prefixes that mean "anyone".
var internetSources = map[string]bool{"*": true, "internet": true, "any": true, "0.0.0.0/0": true, "0.0.0.0": true, "::/0": true}

// openAdminPorts returns the admin ports that an inbound allow rule from
// the internet opens, sorted.
func openAdminPorts(rules []nsgRule) []int {
	open := map[int]bool{}
	for _, r := range rules {
		p := r.Properties
		if !strings.EqualFold(p.Access, "Allow") || !strings.EqualFold(p.Direction, "Inbound") {
			continue
		}
		if !(p.Protocol == "" || p.Protocol == "*" || strings.EqualFold(p.Protocol, "Tcp")) {
			continue
		}
		srcs := append([]string{p.SourceAddressPrefix}, p.SourceAddressPrefixes...)
		fromInternet := false
		for _, s := range srcs {
			if internetSources[strings.ToLower(strings.TrimSpace(s))] {
				fromInternet = true
			}
		}
		if !fromInternet {
			continue
		}
		ranges := append([]string{p.DestinationPortRange}, p.DestinationPortRanges...)
		for _, port := range AdminPorts {
			for _, pr := range ranges {
				if portIn(port, pr) {
					open[port] = true
				}
			}
		}
	}
	out := make([]int, 0, len(open))
	for p := range open {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func portIn(port int, r string) bool {
	r = strings.TrimSpace(r)
	if r == "" {
		return false
	}
	if r == "*" {
		return true
	}
	lo, hi, found := strings.Cut(r, "-")
	a, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return false
	}
	b := a
	if found {
		if b, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
			return false
		}
	}
	return a <= port && port <= b
}

func joinPorts(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	if len(s) > 1 {
		return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
	}
	return s[0]
}

// AKSCluster is an AKS cluster as the inventory keeps it.
type AKSCluster struct {
	ID        string
	Name      string
	AKS       AKS
	InOlympos bool
}

// EvaluateAKS runs the AKS rules on a cluster of the inventory.
func EvaluateAKS(c AKSCluster) []Finding {
	var out []Finding
	add := func(id string) { out = append(out, olympos(id, c.ID, AKSType, c.Name)) }
	a := c.AKS
	if !a.PrivateCluster && a.AuthorizedIPRanges == 0 && public(a.PublicNetworkAccess) {
		add(RuleAKSPublicAPI)
	}
	if a.PastEndOfSupport != nil && *a.PastEndOfSupport {
		add(RuleAKSEndOfSupport)
	}
	if a.LocalAccounts {
		add(RuleAKSLocalAccounts)
	}
	if !a.AzureRBAC {
		add(RuleAKSAzureRBACOff)
	}
	if a.NetworkPolicy == "" || strings.EqualFold(a.NetworkPolicy, "none") {
		add(RuleAKSNoNetworkPolicy)
	}
	if a.UpgradeChannel == "" || strings.EqualFold(a.UpgradeChannel, "none") {
		add(RuleAKSNoAutoUpgrade)
	}
	if !c.InOlympos {
		add(RuleAKSNotInOlympos)
	}
	return out
}

// Built-in role definition GUIDs the RBAC rules look for.
const (
	RoleOwner       = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	RoleContributor = "b24988ac-6180-42a0-ab88-20f7382dd24c"
)

// EvaluateAuthorization runs the RBAC rules on the subscription's role
// assignments and custom roles.
func EvaluateAuthorization(env Env, as []RoleAssignmentRow, roles []CustomRole) []Finding {
	var out []Finding
	subScope := "/subscriptions/" + env.SubscriptionID
	owners := 0
	for _, a := range as {
		if a.Scope != subScope {
			continue
		}
		role := lastSegment(a.RoleDefinitionID)
		if role == RoleOwner {
			owners++
		}
		if (role == RoleOwner || role == RoleContributor) && strings.EqualFold(a.PrincipalType, "ServicePrincipal") {
			name := "Owner"
			if role == RoleContributor {
				name = "Contributor"
			}
			f := olympos(RuleRBACPrivilegedSP, a.ID, "microsoft.authorization/roleassignments", "service principal "+a.PrincipalID)
			f.Title = "Service principal " + a.PrincipalID + " is " + name + " at subscription scope"
			out = append(out, f)
		}
	}
	if owners > MaxOwners {
		f := olympos(RuleRBACOwners, subScope, "microsoft.resources/subscriptions", env.SubscriptionID)
		f.Title = strconv.Itoa(owners) + " Owners at subscription scope (more than 2)"
		out = append(out, f)
	}
	for _, r := range roles {
		if wildcard(r.Permissions) {
			out = append(out, olympos(RuleRBACWildcardRole, r.ID, "microsoft.authorization/roledefinitions", r.RoleName))
		}
	}
	return out
}

func wildcard(ps []Permission) bool {
	for _, p := range ps {
		for _, a := range p.Actions {
			if strings.TrimSpace(a) == "*" {
				return true
			}
		}
	}
	return false
}

// IdentityCanWrite is the finding of the self-check (SPEC §22.4): the
// Clouds identity holds a write-capable role on the subscription or above.
func IdentityCanWrite(subscriptionID string, roles []string) Finding {
	f := olympos(RuleIdentityCanWrite, "/subscriptions/"+subscriptionID, "microsoft.resources/subscriptions", subscriptionID)
	if len(roles) > 0 {
		f.Title = "The Clouds identity can change this subscription (" + strings.Join(roles, ", ") + ")"
	}
	return f
}
