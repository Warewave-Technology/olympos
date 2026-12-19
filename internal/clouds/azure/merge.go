package azure

import (
	"sort"
	"strings"
)

// PolicyRules maps built-in Azure Policy definitions (their name, a GUID)
// to the Olympos rule that checks the same thing, so a resource that both
// report is one finding with both labels (SPEC §22.6). Defender for Cloud
// recommendations that come from a policy carry its definition too. Each
// GUID is the built-in's name in Azure/azure-policy and on its Learn
// policy-reference page (checked 2026-12-20).
var PolicyRules = map[string]string{
	"0e246bcf-5f6f-4f87-bc6f-775d4712c7ea": RuleAKSPublicAPI,       // Authorized IP ranges should be defined on Kubernetes Services
	"993c2fcd-2b29-49d2-9eb0-df2c3a730c32": RuleAKSLocalAccounts,   // AKS clusters should have local authentication methods disabled
	"4fa4b6c0-31ca-4c0d-b10d-24b96f62a751": RuleStoragePublicBlob,  // Storage account public access should be disallowed
	"8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54": RuleStorageSharedKey,   // Storage accounts should prevent shared key access
	"fe83a0eb-a853-422d-aac2-1bffd182c5d0": RuleStorageMinTLS,      // Storage accounts should have the specified minimum TLS version
	"0b60c0b2-2dc2-4e1c-b5c9-abbed971de53": RuleKeyVaultPurge,      // Key vaults should have deletion protection enabled
	"1e66c121-a66a-4b1f-9b83-0fd99bf0fc2d": RuleKeyVaultSoftDelete, // Key vaults should have soft delete enabled
	"12d4fa5e-1f9f-4c21-97a9-b99b3c6611b5": RuleKeyVaultPolicies,   // Azure Key Vault should use RBAC permission model
	"55615ac9-af46-4a59-874e-391cc3dfb490": RuleKeyVaultPublic,     // Azure Key Vault should have firewall enabled or public network access disabled
	"405c5871-3e91-4644-8a63-58e19d68ff5b": RuleKeyVaultPublic,     // Azure Key Vault should disable public network access
	"5e1de0e3-42cb-4ebc-a86d-61d0c619ca48": RulePostgresPublic,     // Public network access should be disabled for PostgreSQL flexible servers
	"1b8ca024-1d5c-4dec-8995-b1a932b41780": RuleSQLPublic,          // Public network access on Azure SQL Database should be disabled
	"4f11b553-d42e-4e3a-89be-32ca364cad4c": RuleRBACOwners,         // A maximum of 3 owners should be designated for your subscription
}

// policyRule finds the Olympos rule of a policy definition, by its name or
// its full ID.
func policyRule(definition string) (string, bool) {
	definition = strings.ToLower(definition)
	if i := strings.LastIndex(definition, "/"); i >= 0 {
		definition = definition[i+1:]
	}
	r, ok := PolicyRules[definition]
	return r, ok
}

// severity maps a source's severity or impact to Olympos's.
func severity(s string) string {
	switch strings.ToLower(s) {
	case "high", "critical":
		return SeverityHigh
	case "low":
		return SeverityLow
	}
	return SeverityMedium
}

// Merge makes one finding per resource and rule from every source:
// Olympos findings as they are, Defender recommendations, policy states and
// Advisor recommendations under the Olympos rule they map to (adding their
// label) or under their own ID. names gives a resource's type and name from
// the inventory, for findings only a source reported.
func Merge(olympos []Finding, assessments []Assessment, states []PolicyState, advices []Advice, names func(resourceID string) (typ, name string)) []Finding {
	type key struct{ res, rule string }
	byKey := map[key]*Finding{}
	var order []key
	put := func(f Finding, source string) {
		k := key{f.ResourceID, f.RuleID}
		if have, ok := byKey[k]; ok {
			for _, s := range have.Sources {
				if s == source {
					return
				}
			}
			have.Sources = append(have.Sources, source)
			return
		}
		if f.ResourceType == "" || f.ResourceName == "" {
			typ, name := names(f.ResourceID)
			if f.ResourceType == "" {
				f.ResourceType = typ
			}
			if f.ResourceName == "" {
				f.ResourceName = name
			}
			if f.ResourceName == "" {
				f.ResourceName = lastSegment(f.ResourceID)
			}
		}
		f.Sources = []string{source}
		byKey[k] = &f
		order = append(order, k)
	}
	fromRule := func(ruleID, resourceID string) Finding {
		r := ruleByID[ruleID]
		return Finding{ResourceID: resourceID, RuleID: r.ID, Severity: r.Severity, Title: r.Title, Remediation: r.Remediation, Exposed: r.Exposed}
	}
	for _, f := range olympos {
		put(f, SourceOlympos)
	}
	for _, a := range assessments {
		if rule, ok := policyRule(a.Policy); ok && a.Policy != "" {
			put(fromRule(rule, a.ResourceID), SourceDefender)
			continue
		}
		put(Finding{ResourceID: a.ResourceID, RuleID: "defender:" + a.Key, Severity: severity(a.Severity), Title: bound(a.Title, 300),
			Remediation: bound(a.Remediation, 1000)}, SourceDefender)
	}
	for _, p := range states {
		if rule, ok := policyRule(p.Definition); ok {
			put(fromRule(rule, p.ResourceID), SourcePolicy)
			continue
		}
		title := "Not compliant with policy " + p.Definition
		if p.Assignment != "" {
			title += " (assignment " + p.Assignment + ")"
		}
		put(Finding{ResourceID: p.ResourceID, RuleID: "policy:" + p.Definition, Severity: SeverityMedium, Title: bound(title, 300)}, SourcePolicy)
	}
	for _, a := range advices {
		title := a.Problem
		if title == "" {
			title = "Advisor security recommendation " + a.TypeID
		}
		put(Finding{ResourceID: a.ResourceID, RuleID: "advisor:" + a.TypeID, Severity: severity(a.Impact), Title: bound(title, 300),
			Remediation: bound(a.Solution, 1000)}, SourceAdvisor)
	}
	out := make([]Finding, 0, len(order))
	for _, k := range order {
		f := *byKey[k]
		sort.Strings(f.Sources)
		out = append(out, f)
	}
	return out
}
