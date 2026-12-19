package azure

import (
	"path"
	"regexp"
	"strings"
)

// The three roles Clouds asks for, by their built-in definition IDs. They
// are exempt from the self-check: their non-read actions do not change
// resources (Cost Management Reader holds Microsoft.Support/*, Security
// Reader a few IoT download actions).
const (
	RoleReader               = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
	RoleSecurityReader       = "39bc4728-0917-49c7-9d2c-d95423bc2eb4"
	RoleCostManagementReader = "72fafb9e-0641-4937-9268-a91bfd8191a3"
)

// Roles is the role matrix of a subscription.
type Roles struct {
	Reader               bool `json:"reader"`
	SecurityReader       bool `json:"security_reader"`
	CostManagementReader bool `json:"cost_management_reader"`
}

// WriteRole is a write-capable role the self-check found.
type WriteRole struct {
	Role             string   `json:"role"`
	RoleDefinitionID string   `json:"role_definition_id"`
	Scope            string   `json:"scope"`
	Actions          []string `json:"actions"`
}

// maxShownActions is how many non-read actions a WriteRole names.
const maxShownActions = 5

// roleGUID is the last segment of a role definition ID.
func roleGUID(id string) string { return strings.ToLower(path.Base(id)) }

// IsReadAction reports whether an action or data action only reads.
func IsReadAction(a string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(a)), "/read")
}

// glob matches an action pattern with * wildcards, without case.
func glob(pattern, s string) bool {
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(strings.ToLower(pattern)), `\*`, ".*") + "$"
	ok, _ := regexp.MatchString(re, strings.ToLower(s))
	return ok
}

// removed reports whether one of nots covers action entirely.
func removed(action string, nots []string) bool {
	for _, n := range nots {
		if glob(n, action) {
			return true
		}
	}
	return false
}

// WriteActions are the role's actions and data actions that are not reads
// and that its not-actions do not remove; none for the three exempt roles.
func WriteActions(d RoleDefinition) []string {
	switch roleGUID(d.Name) {
	case RoleReader, RoleSecurityReader, RoleCostManagementReader:
		return nil
	}
	var out []string
	for _, p := range d.Permissions {
		for _, a := range p.Actions {
			if !IsReadAction(a) && !removed(a, p.NotActions) {
				out = append(out, a)
			}
		}
		for _, a := range p.DataActions {
			if !IsReadAction(a) && !removed(a, p.NotDataActions) {
				out = append(out, a)
			}
		}
	}
	return out
}

// subscriptionOrAbove reports whether scope is the subscription, a
// management group or the root (assignedTo returns only scopes at, above
// or below the subscription it is asked at).
func subscriptionOrAbove(scope, subscriptionID string) bool {
	s := strings.ToLower(strings.TrimSuffix(scope, "/"))
	return s == "" || s == "/subscriptions/"+subscriptionID || strings.HasPrefix(s, "/providers/microsoft.management/managementgroups/")
}

// Assess builds the role matrix and the write-capable roles of a
// subscription from the identity's assignments and their definitions
// (by definition ID, lower-case). An assignment below the subscription
// (a resource group) counts for the self-check, not for the matrix.
func Assess(subscriptionID string, assignments []Assignment, defs map[string]RoleDefinition) (Roles, []WriteRole) {
	var roles Roles
	var writes []WriteRole
	seen := map[string]bool{}
	for _, a := range assignments {
		g := roleGUID(a.RoleDefinitionID)
		if subscriptionOrAbove(a.Scope, subscriptionID) {
			switch g {
			case RoleReader:
				roles.Reader = true
			case RoleSecurityReader:
				roles.SecurityReader = true
			case RoleCostManagementReader:
				roles.CostManagementReader = true
			}
		}
		d, ok := defs[strings.ToLower(a.RoleDefinitionID)]
		if !ok {
			continue
		}
		acts := WriteActions(d)
		k := g + "|" + strings.ToLower(a.Scope)
		if len(acts) == 0 || seen[k] {
			continue
		}
		seen[k] = true
		if len(acts) > maxShownActions {
			acts = acts[:maxShownActions]
		}
		writes = append(writes, WriteRole{Role: d.RoleName, RoleDefinitionID: a.RoleDefinitionID, Scope: a.Scope, Actions: acts})
	}
	return roles, writes
}
