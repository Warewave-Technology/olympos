package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
)

// PageSize is Resource Graph's page (its maximum).
const PageSize = 1000

// inventoryQuery is the one inventory query: the core columns of every
// resource, and the properties of AKS clusters only, which are decoded
// into the positive list of AKS below and nothing else.
const inventoryQuery = `resources
| project id, name, type, location, resourceGroup, kind, sku = tostring(sku.name), tags,
  props = iff(type =~ 'microsoft.containerservice/managedclusters', properties, dynamic(null))
| order by id asc`

// AKSType is the ARM type of an AKS cluster, lower-case as ARG gives it.
const AKSType = "microsoft.containerservice/managedclusters"

// Resource is what the inventory keeps of a resource (SPEC §22.5).
type Resource struct {
	ID            string
	Name          string
	Type          string
	Location      string
	ResourceGroup string
	Kind          string
	SKU           string
	Tags          map[string]string
	AKS           *AKS
}

// Pool is a node pool of an AKS cluster.
type Pool struct {
	Name    string `json:"name"`
	Count   int    `json:"count"`
	Mode    string `json:"mode"`
	VMSize  string `json:"vm_size"`
	OSType  string `json:"os_type"`
	Version string `json:"version"`
}

// AKS is the positive list of an AKS cluster's properties.
type AKS struct {
	Version             string `json:"version"`
	NodeResourceGroup   string `json:"node_resource_group"`
	PrivateCluster      bool   `json:"private_cluster"`
	AuthorizedIPRanges  int    `json:"authorized_ip_ranges"`
	AzureRBAC           bool   `json:"azure_rbac"`
	LocalAccounts       bool   `json:"local_accounts"`
	RBAC                bool   `json:"rbac"`
	NetworkPolicy       string `json:"network_policy"`
	NetworkPlugin       string `json:"network_plugin"`
	UpgradeChannel      string `json:"upgrade_channel"`
	SupportPlan         string `json:"support_plan"`
	PublicNetworkAccess string `json:"public_network_access"`
	Pools               []Pool `json:"pools"`
	Nodes               int    `json:"nodes"`
	// PastEndOfSupport is set by the collector from the location's
	// supported versions; nil when they could not be read.
	PastEndOfSupport *bool `json:"past_end_of_support,omitempty"`
}

const maxPools = 100

type aksRaw struct {
	KubernetesVersion        string `json:"kubernetesVersion"`
	CurrentKubernetesVersion string `json:"currentKubernetesVersion"`
	NodeResourceGroup        string `json:"nodeResourceGroup"`
	EnableRBAC               *bool  `json:"enableRBAC"`
	DisableLocalAccounts     *bool  `json:"disableLocalAccounts"`
	SupportPlan              string `json:"supportPlan"`
	PublicNetworkAccess      string `json:"publicNetworkAccess"`
	APIServerAccessProfile   *struct {
		EnablePrivateCluster *bool             `json:"enablePrivateCluster"`
		AuthorizedIPRanges   []json.RawMessage `json:"authorizedIPRanges"`
	} `json:"apiServerAccessProfile"`
	AADProfile *struct {
		EnableAzureRBAC *bool `json:"enableAzureRBAC"`
	} `json:"aadProfile"`
	NetworkProfile *struct {
		NetworkPolicy string `json:"networkPolicy"`
		NetworkPlugin string `json:"networkPlugin"`
	} `json:"networkProfile"`
	AutoUpgradeProfile *struct {
		UpgradeChannel string `json:"upgradeChannel"`
	} `json:"autoUpgradeProfile"`
	AgentPoolProfiles []struct {
		Name                       string `json:"name"`
		Count                      *int   `json:"count"`
		Mode                       string `json:"mode"`
		VMSize                     string `json:"vmSize"`
		OSType                     string `json:"osType"`
		OrchestratorVersion        string `json:"orchestratorVersion"`
		CurrentOrchestratorVersion string `json:"currentOrchestratorVersion"`
	} `json:"agentPoolProfiles"`
}

func parseAKS(raw json.RawMessage) (*AKS, error) {
	var r aksRaw
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	a := &AKS{Version: r.CurrentKubernetesVersion, NodeResourceGroup: r.NodeResourceGroup, SupportPlan: r.SupportPlan,
		PublicNetworkAccess: r.PublicNetworkAccess, LocalAccounts: r.DisableLocalAccounts == nil || !*r.DisableLocalAccounts,
		RBAC: r.EnableRBAC == nil || *r.EnableRBAC}
	if a.Version == "" {
		a.Version = r.KubernetesVersion
	}
	if p := r.APIServerAccessProfile; p != nil {
		a.PrivateCluster = p.EnablePrivateCluster != nil && *p.EnablePrivateCluster
		a.AuthorizedIPRanges = len(p.AuthorizedIPRanges)
	}
	if p := r.AADProfile; p != nil {
		a.AzureRBAC = p.EnableAzureRBAC != nil && *p.EnableAzureRBAC
	}
	if p := r.NetworkProfile; p != nil {
		a.NetworkPolicy, a.NetworkPlugin = p.NetworkPolicy, p.NetworkPlugin
	}
	if p := r.AutoUpgradeProfile; p != nil {
		a.UpgradeChannel = p.UpgradeChannel
	}
	for i, p := range r.AgentPoolProfiles {
		n := 0
		if p.Count != nil {
			n = *p.Count
		}
		a.Nodes += n
		if i >= maxPools {
			continue
		}
		v := p.CurrentOrchestratorVersion
		if v == "" {
			v = p.OrchestratorVersion
		}
		a.Pools = append(a.Pools, Pool{Name: p.Name, Count: n, Mode: p.Mode, VMSize: p.VMSize, OSType: p.OSType, Version: v})
	}
	return a, nil
}

type argRow struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Type          string            `json:"type"`
	Location      string            `json:"location"`
	ResourceGroup string            `json:"resourceGroup"`
	Kind          string            `json:"kind"`
	SKU           string            `json:"sku"`
	Tags          map[string]string `json:"tags"`
	Props         json.RawMessage   `json:"props"`
}

// Inventory reads the subscription's resources page by page, calling
// page with each page before the next is read. It stops after max
// resources and reports that it did (truncated).
func (r *Reader) Inventory(ctx context.Context, subscriptionID string, max int, page func([]Resource) error) (truncated bool, err error) {
	skip := ""
	seen := 0
	for i := 0; ; i++ {
		opts := map[string]any{"$top": PageSize, "resultFormat": "objectArray"}
		if skip != "" {
			opts["$skipToken"] = skip
		}
		body := map[string]any{"subscriptions": []string{subscriptionID}, "query": inventoryQuery, "options": opts}
		var resp struct {
			Data      []argRow `json:"data"`
			SkipToken string   `json:"$skipToken"`
		}
		if err := r.C.Post(ctx, "/providers/Microsoft.ResourceGraph/resources", q(arm.APIVersionResourceGraph), body, &resp); err != nil {
			return false, err
		}
		out := make([]Resource, 0, len(resp.Data))
		for _, row := range resp.Data {
			if seen == max {
				truncated = true
				break
			}
			res := Resource{ID: strings.ToLower(row.ID), Name: row.Name, Type: strings.ToLower(row.Type), Location: row.Location,
				ResourceGroup: row.ResourceGroup, Kind: row.Kind, SKU: row.SKU, Tags: boundTags(row.Tags)}
			if res.ID == "" || !strings.HasPrefix(res.ID, "/subscriptions/"+subscriptionID+"/") {
				continue
			}
			if res.Type == AKSType && len(row.Props) > 0 && string(row.Props) != "null" {
				a, err := parseAKS(row.Props)
				if err != nil {
					return false, fmt.Errorf("AKS cluster %s does not decode: %w", res.Name, err)
				}
				res.AKS = a
			}
			out = append(out, res)
			seen++
		}
		if err := page(out); err != nil {
			return false, err
		}
		if truncated || resp.SkipToken == "" {
			return truncated, nil
		}
		if i > max/PageSize+10 {
			return false, fmt.Errorf("resource graph: too many pages")
		}
		skip = resp.SkipToken
	}
}
