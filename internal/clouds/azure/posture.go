package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
)

// Posture reads (SPEC §22.6, milestone C2). Every query projects a positive
// list of properties per type in the query itself (pack), so nothing else
// of a resource leaves Azure: no key, secret or connection string is ever
// in a response.

// PostureTypes are the resource types the Olympos rules look at.
var PostureTypes = []string{
	"microsoft.storage/storageaccounts",
	"microsoft.keyvault/vaults",
	"microsoft.network/networksecuritygroups",
	"microsoft.network/networkinterfaces",
	"microsoft.network/publicipaddresses",
	"microsoft.compute/disks",
	"microsoft.compute/snapshots",
	"microsoft.compute/virtualmachines",
	"microsoft.dbforpostgresql/flexibleservers",
	"microsoft.sql/servers",
}

const postureQuery = `resources
| where type in~ (%s)
| extend t = tolower(type)
| project id, name, type = t, resourceGroup, location, props = case(
  t == 'microsoft.storage/storageaccounts', pack('allowBlobPublicAccess', properties.allowBlobPublicAccess,
    'publicNetworkAccess', properties.publicNetworkAccess, 'defaultAction', properties.networkAcls.defaultAction,
    'allowSharedKeyAccess', properties.allowSharedKeyAccess, 'minimumTlsVersion', properties.minimumTlsVersion),
  t == 'microsoft.keyvault/vaults', pack('publicNetworkAccess', properties.publicNetworkAccess,
    'defaultAction', properties.networkAcls.defaultAction, 'enablePurgeProtection', properties.enablePurgeProtection,
    'enableSoftDelete', properties.enableSoftDelete, 'enableRbacAuthorization', properties.enableRbacAuthorization),
  t == 'microsoft.network/networksecuritygroups', pack('securityRules', properties.securityRules),
  t == 'microsoft.network/networkinterfaces', pack('virtualMachine', properties.virtualMachine.id,
    'privateEndpoint', properties.privateEndpoint.id, 'ipConfigurations', properties.ipConfigurations),
  t == 'microsoft.network/publicipaddresses', pack('ipConfiguration', properties.ipConfiguration.id,
    'natGateway', properties.natGateway.id),
  t == 'microsoft.compute/disks', pack('diskState', properties.diskState, 'managedBy', managedBy,
    'diskSizeGB', properties.diskSizeGB),
  t == 'microsoft.compute/snapshots', pack('timeCreated', properties.timeCreated, 'diskSizeGB', properties.diskSizeGB),
  t == 'microsoft.compute/virtualmachines', pack('powerState', properties.extended.instanceView.powerState.code),
  t == 'microsoft.dbforpostgresql/flexibleservers', pack('publicNetworkAccess', properties.network.publicNetworkAccess,
    'backupRetentionDays', properties.backup.backupRetentionDays, 'geoRedundantBackup', properties.backup.geoRedundantBackup,
    'haMode', properties.highAvailability.mode),
  t == 'microsoft.sql/servers', pack('publicNetworkAccess', properties.publicNetworkAccess,
    'minimalTlsVersion', properties.minimalTlsVersion),
  dynamic(null))
| order by id asc`

func postureTypeList() string {
	q := make([]string, len(PostureTypes))
	for i, t := range PostureTypes {
		q[i] = "'" + t + "'"
	}
	return strings.Join(q, ", ")
}

// PostureResource is a resource with the properties its rules need.
type PostureResource struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Type          string          `json:"type"`
	ResourceGroup string          `json:"resourceGroup"`
	Location      string          `json:"location"`
	Props         json.RawMessage `json:"props"`
}

// graph runs a Resource Graph query on one subscription page by page. each
// is called with every row; it stops after max rows (truncated).
func (r *Reader) graph(ctx context.Context, subscriptionID, query string, max int, each func(json.RawMessage) error) (truncated bool, err error) {
	skip := ""
	seen := 0
	for i := 0; ; i++ {
		opts := map[string]any{"$top": PageSize, "resultFormat": "objectArray"}
		if skip != "" {
			opts["$skipToken"] = skip
		}
		body := map[string]any{"subscriptions": []string{subscriptionID}, "query": query, "options": opts}
		var resp struct {
			Data      []json.RawMessage `json:"data"`
			SkipToken string            `json:"$skipToken"`
		}
		if err := r.C.Post(ctx, "/providers/Microsoft.ResourceGraph/resources", q(arm.APIVersionResourceGraph), body, &resp); err != nil {
			return false, err
		}
		for _, row := range resp.Data {
			if seen == max {
				return true, nil
			}
			if err := each(row); err != nil {
				return false, err
			}
			seen++
		}
		if resp.SkipToken == "" {
			return false, nil
		}
		if i > max/PageSize+10 {
			return false, fmt.Errorf("resource graph: too many pages")
		}
		skip = resp.SkipToken
	}
}

// inSubscription reports whether a lower-case ARM ID belongs to the
// subscription.
func inSubscription(id, subscriptionID string) bool {
	return strings.HasPrefix(id, "/subscriptions/"+subscriptionID+"/")
}

// PostureResources reads the resources the Olympos rules look at, at most
// max of them.
func (r *Reader) PostureResources(ctx context.Context, subscriptionID string, max int, each func(PostureResource) error) (truncated bool, err error) {
	return r.graph(ctx, subscriptionID, fmt.Sprintf(postureQuery, postureTypeList()), max, func(raw json.RawMessage) error {
		var p PostureResource
		if err := json.Unmarshal(raw, &p); err != nil {
			return fmt.Errorf("posture row does not decode: %w", err)
		}
		p.ID = strings.ToLower(p.ID)
		if !inSubscription(p.ID, subscriptionID) {
			return nil
		}
		return each(p)
	})
}

const authorizationQuery = `authorizationresources
| where type =~ 'microsoft.authorization/roleassignments'
  or (type =~ 'microsoft.authorization/roledefinitions'
    and (properties.type =~ 'CustomRole' or properties.roleType =~ 'CustomRole'))
| extend t = tolower(type)
| project id, type = t, props = iff(t == 'microsoft.authorization/roleassignments',
  pack('principalType', properties.principalType, 'principalId', properties.principalId,
    'roleDefinitionId', properties.roleDefinitionId, 'scope', properties.scope),
  pack('roleName', properties.roleName, 'permissions', properties.permissions))
| order by id asc`

// RoleAssignmentRow is a role assignment of any principal on the
// subscription (for the RBAC rules; object IDs only, never names).
type RoleAssignmentRow struct {
	ID               string
	PrincipalType    string
	PrincipalID      string
	RoleDefinitionID string // lower-case
	Scope            string // lower-case
}

// CustomRole is a custom role definition visible in the subscription.
type CustomRole struct {
	ID          string
	RoleName    string
	Permissions []Permission
}

// Authorization reads the role assignments and custom roles of the
// subscription, at most max rows.
func (r *Reader) Authorization(ctx context.Context, subscriptionID string, max int) (as []RoleAssignmentRow, roles []CustomRole, truncated bool, err error) {
	truncated, err = r.graph(ctx, subscriptionID, authorizationQuery, max, func(raw json.RawMessage) error {
		var row struct {
			ID    string `json:"id"`
			Type  string `json:"type"`
			Props struct {
				PrincipalType    string       `json:"principalType"`
				PrincipalID      string       `json:"principalId"`
				RoleDefinitionID string       `json:"roleDefinitionId"`
				Scope            string       `json:"scope"`
				RoleName         string       `json:"roleName"`
				Permissions      []Permission `json:"permissions"`
			} `json:"props"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			return fmt.Errorf("authorization row does not decode: %w", err)
		}
		switch strings.ToLower(row.Type) {
		case "microsoft.authorization/roleassignments":
			as = append(as, RoleAssignmentRow{ID: strings.ToLower(row.ID), PrincipalType: row.Props.PrincipalType, PrincipalID: strings.ToLower(row.Props.PrincipalID),
				RoleDefinitionID: strings.ToLower(row.Props.RoleDefinitionID), Scope: strings.ToLower(row.Props.Scope)})
		case "microsoft.authorization/roledefinitions":
			roles = append(roles, CustomRole{ID: strings.ToLower(row.ID), RoleName: row.Props.RoleName, Permissions: row.Props.Permissions})
		}
		return nil
	})
	return as, roles, truncated, err
}

const defenderQuery = `securityresources
| where type =~ 'microsoft.security/assessments' and properties.status.code =~ 'Unhealthy'
| extend lid = tolower(id)
| project key = tolower(name),
  resourceId = tolower(coalesce(tostring(properties.resourceDetails.Id), tostring(properties.resourceDetails.id),
    tostring(split(lid, '/providers/microsoft.security/assessments/')[0]))),
  title = tostring(properties.displayName), severity = tostring(properties.metadata.severity),
  policy = tolower(tostring(properties.metadata.policyDefinitionId)), remediation = tostring(properties.metadata.remediationDescription)
| order by resourceId asc, key asc`

const secureScoreQuery = `securityresources
| where type =~ 'microsoft.security/securescores' and name =~ 'ascScore'
| project current = todouble(properties.score.current), max = todouble(properties.score.max)`

// Assessment is an unhealthy Defender for Cloud recommendation on a
// resource.
type Assessment struct {
	Key         string `json:"key"`
	ResourceID  string `json:"resourceId"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Policy      string `json:"policy"` // the policy definition ID it comes from, lower-case, or ""
	Remediation string `json:"remediation"`
}

// Assessments reads the unhealthy Defender recommendations, at most max.
func (r *Reader) Assessments(ctx context.Context, subscriptionID string, max int) (out []Assessment, truncated bool, err error) {
	truncated, err = r.graph(ctx, subscriptionID, defenderQuery, max, func(raw json.RawMessage) error {
		var a Assessment
		if err := json.Unmarshal(raw, &a); err != nil {
			return fmt.Errorf("assessment does not decode: %w", err)
		}
		if a.ResourceID == "/subscriptions/"+subscriptionID || inSubscription(a.ResourceID, subscriptionID) {
			out = append(out, a)
		}
		return nil
	})
	return out, truncated, err
}

// SecureScore reads the subscription's Defender secure score; ok is false
// when Defender has none (it is not on).
func (r *Reader) SecureScore(ctx context.Context, subscriptionID string) (current, max float64, ok bool, err error) {
	_, err = r.graph(ctx, subscriptionID, secureScoreQuery, 1, func(raw json.RawMessage) error {
		var s struct {
			Current *float64 `json:"current"`
			Max     *float64 `json:"max"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("secure score does not decode: %w", err)
		}
		if s.Current != nil && s.Max != nil {
			current, max, ok = *s.Current, *s.Max, true
		}
		return nil
	})
	return current, max, ok, err
}

// Pricings reads the Defender plans of the subscription: plan name to
// tier (Free or Standard).
func (r *Reader) Pricings(ctx context.Context, subscriptionID string) (map[string]string, error) {
	var v struct {
		Value []struct {
			Name       string `json:"name"`
			Properties struct {
				PricingTier string `json:"pricingTier"`
			} `json:"properties"`
		} `json:"value"`
	}
	if err := r.C.Get(ctx, "/subscriptions/"+subscriptionID+"/providers/Microsoft.Security/pricings", q(arm.APIVersionSecurity), &v); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, p := range v.Value {
		if len(out) == 100 {
			break
		}
		if p.Name != "" {
			out[p.Name] = p.Properties.PricingTier
		}
	}
	return out, nil
}

const policyQuery = `policyresources
| where type =~ 'microsoft.policyinsights/policystates' and properties.complianceState =~ 'NonCompliant'
| project resourceId = tolower(tostring(properties.resourceId)), definition = tolower(tostring(properties.policyDefinitionName)),
  definitionId = tolower(tostring(properties.policyDefinitionId)), assignment = tostring(properties.policyAssignmentName)
| order by resourceId asc, definition asc`

// PolicyState is a resource not compliant with a policy.
type PolicyState struct {
	ResourceID   string `json:"resourceId"`
	Definition   string `json:"definition"` // the definition's name (a GUID for built-ins)
	DefinitionID string `json:"definitionId"`
	Assignment   string `json:"assignment"`
}

// PolicyStates reads the non-compliant policy states, at most max.
func (r *Reader) PolicyStates(ctx context.Context, subscriptionID string, max int) (out []PolicyState, truncated bool, err error) {
	truncated, err = r.graph(ctx, subscriptionID, policyQuery, max, func(raw json.RawMessage) error {
		var p PolicyState
		if err := json.Unmarshal(raw, &p); err != nil {
			return fmt.Errorf("policy state does not decode: %w", err)
		}
		if p.Definition != "" && (p.ResourceID == "/subscriptions/"+subscriptionID || inSubscription(p.ResourceID, subscriptionID)) {
			out = append(out, p)
		}
		return nil
	})
	return out, truncated, err
}

const advisorQuery = `advisorresources
| where type =~ 'microsoft.advisor/recommendations' and properties.category =~ 'Security'
| project resourceId = tolower(tostring(properties.resourceMetadata.resourceId)), typeId = tolower(tostring(properties.recommendationTypeId)),
  problem = tostring(properties.shortDescription.problem), solution = tostring(properties.shortDescription.solution),
  impact = tostring(properties.impact)
| order by resourceId asc, typeId asc`

// Advice is an Advisor security recommendation.
type Advice struct {
	ResourceID string `json:"resourceId"`
	TypeID     string `json:"typeId"`
	Problem    string `json:"problem"`
	Solution   string `json:"solution"`
	Impact     string `json:"impact"`
}

// Advices reads Advisor's security recommendations, at most max.
func (r *Reader) Advices(ctx context.Context, subscriptionID string, max int) (out []Advice, truncated bool, err error) {
	truncated, err = r.graph(ctx, subscriptionID, advisorQuery, max, func(raw json.RawMessage) error {
		var a Advice
		if err := json.Unmarshal(raw, &a); err != nil {
			return fmt.Errorf("advisor recommendation does not decode: %w", err)
		}
		if a.TypeID != "" && (a.ResourceID == "/subscriptions/"+subscriptionID || inSubscription(a.ResourceID, subscriptionID)) {
			out = append(out, a)
		}
		return nil
	})
	return out, truncated, err
}

// ActivityEvent is an Activity Log entry, as much of it as the risky
// changes need.
type ActivityEvent struct {
	ID           string
	At           time.Time
	Operation    string // lower-case operation name
	Status       string
	Caller       string
	ResourceID   string // lower-case
	ResourceType string // lower-case
}

// ActivityLog reads the subscription's Activity Log events from..to (UTC),
// calling each with every event; at most max events.
func (r *Reader) ActivityLog(ctx context.Context, subscriptionID string, from, to time.Time, max int, each func(ActivityEvent) error) (truncated bool, err error) {
	v := q(arm.APIVersionActivityLog)
	v.Set("$filter", arm.ActivityLogFilter(from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339)))
	seen := 0
	err = r.C.GetPages(ctx, "/subscriptions/"+subscriptionID+"/providers/Microsoft.Insights/eventtypes/management/values", v, func(raw json.RawMessage) error {
		if seen == max {
			truncated = true
			return errStop
		}
		var e struct {
			EventDataID    string    `json:"eventDataId"`
			EventTimestamp time.Time `json:"eventTimestamp"`
			Caller         string    `json:"caller"`
			ResourceID     string    `json:"resourceId"`
			OperationName  struct {
				Value string `json:"value"`
			} `json:"operationName"`
			Status struct {
				Value string `json:"value"`
			} `json:"status"`
			ResourceType struct {
				Value string `json:"value"`
			} `json:"resourceType"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("activity log event does not decode: %w", err)
		}
		seen++
		return each(ActivityEvent{ID: e.EventDataID, At: e.EventTimestamp, Operation: strings.ToLower(e.OperationName.Value),
			Status: e.Status.Value, Caller: bound(e.Caller, 256), ResourceID: strings.ToLower(e.ResourceID), ResourceType: strings.ToLower(e.ResourceType.Value)})
	})
	if err == errStop {
		err = nil
	}
	return truncated, err
}

var errStop = fmt.Errorf("stop")

func bound(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

const resourceChangesQuery = `resourcechanges
| where todatetime(properties.changeAttributes.timestamp) > datetime(%s)
  and todatetime(properties.changeAttributes.timestamp) <= datetime(%s)
  and properties.changeType =~ 'Update'
| extend c = properties.changes
| extend publicNetworkAccess = tostring(c['properties.publicNetworkAccess'].newValue),
  allowBlobPublicAccess = tostring(c['properties.allowBlobPublicAccess'].newValue),
  defaultAction = tostring(c['properties.networkAcls.defaultAction'].newValue)
| where publicNetworkAccess =~ 'Enabled' or allowBlobPublicAccess =~ 'true' or defaultAction =~ 'Allow'
| project id = tostring(properties.changeAttributes.changeId), at = todatetime(properties.changeAttributes.timestamp),
  resourceId = tolower(tostring(properties.targetResourceId)), resourceType = tolower(tostring(properties.targetResourceType)),
  changedBy = tostring(properties.changeAttributes.changedBy), publicNetworkAccess, allowBlobPublicAccess, defaultAction
| order by at asc`

// PublicAccessChange is a change that opened a resource to the internet
// (Resource Graph resourcechanges).
type PublicAccessChange struct {
	ID           string    `json:"id"`
	At           time.Time `json:"at"`
	ResourceID   string    `json:"resourceId"`
	ResourceType string    `json:"resourceType"`
	ChangedBy    string    `json:"changedBy"`
	// The properties that changed, with their new value.
	PublicNetworkAccess   string `json:"publicNetworkAccess"`
	AllowBlobPublicAccess string `json:"allowBlobPublicAccess"`
	DefaultAction         string `json:"defaultAction"`
}

// PublicAccessChanges reads the changes from..to that opened public
// access, at most max.
func (r *Reader) PublicAccessChanges(ctx context.Context, subscriptionID string, from, to time.Time, max int) (out []PublicAccessChange, truncated bool, err error) {
	query := fmt.Sprintf(resourceChangesQuery, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
	truncated, err = r.graph(ctx, subscriptionID, query, max, func(raw json.RawMessage) error {
		var c PublicAccessChange
		if err := json.Unmarshal(raw, &c); err != nil {
			return fmt.Errorf("resource change does not decode: %w", err)
		}
		c.ChangedBy = bound(c.ChangedBy, 256)
		if c.ID != "" && inSubscription(c.ResourceID, subscriptionID) {
			out = append(out, c)
		}
		return nil
	})
	return out, truncated, err
}
