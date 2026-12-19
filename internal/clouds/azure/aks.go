package azure

import (
	"strings"
)

// NodeGroup parses a node's providerID (SPEC §4, azure:///subscriptions/
// <sub>/resourceGroups/<rg>/providers/…) into its subscription and
// resource group, lower-case; ok false for anything else.
func NodeGroup(providerID string) (subscriptionID, resourceGroup string, ok bool) {
	p := strings.TrimPrefix(providerID, "azure://")
	if p == providerID {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(parts) < 4 || !strings.EqualFold(parts[0], "subscriptions") || !strings.EqualFold(parts[2], "resourceGroups") {
		return "", "", false
	}
	if !IsGUID(parts[1]) || parts[3] == "" {
		return "", "", false
	}
	return strings.ToLower(parts[1]), strings.ToLower(parts[3]), true
}

// Minor is "1.29" of "1.29.9".
func Minor(version string) string {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[0] + "." + parts[1]
}

// PastEndOfSupport reports whether version is past the end of support in
// a location whose supported minor versions and their plans are
// supported. A minor version supported only under long-term support is
// past it for a cluster that is not on that plan.
func PastEndOfSupport(version, supportPlan string, supported map[string][]string) bool {
	plans, ok := supported[Minor(version)]
	if !ok {
		return true
	}
	if len(plans) == 0 {
		return false
	}
	for _, p := range plans {
		if strings.EqualFold(p, "KubernetesOfficial") || strings.EqualFold(p, supportPlan) {
			return false
		}
	}
	return true
}
