package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
)

// Reader reads Azure through one arm.Client.
type Reader struct {
	C *arm.Client
}

func q(apiVersion string) url.Values { return url.Values{"api-version": {apiVersion}} }

// Tenant is one entry of GET /tenants.
type Tenant struct {
	TenantID      string `json:"tenantId"`
	DefaultDomain string `json:"defaultDomain"`
	DisplayName   string `json:"displayName"`
}

// Tenant returns tenantID's entry of GET /tenants: its default domain and
// display name, each "" when Azure's answer has none (an answer to a
// service principal may carry neither), or a zero Tenant when it is not
// listed.
func (r *Reader) Tenant(ctx context.Context, tenantID string) (Tenant, error) {
	var out Tenant
	err := r.C.GetPages(ctx, "/tenants", q(arm.APIVersionResources), func(raw json.RawMessage) error {
		var t Tenant
		if json.Unmarshal(raw, &t) == nil && strings.EqualFold(t.TenantID, tenantID) {
			out = Tenant{TenantID: t.TenantID, DefaultDomain: bound(t.DefaultDomain, 253), DisplayName: bound(t.DisplayName, 256)}
		}
		return nil
	})
	return out, err
}

// Subscription is one entry of GET /subscriptions.
type Subscription struct {
	SubscriptionID string            `json:"subscriptionId"`
	DisplayName    string            `json:"displayName"`
	State          string            `json:"state"`
	TenantID       string            `json:"tenantId"`
	Tags           map[string]string `json:"tags"`
}

// maxTags bounds what one subscription or resource keeps of its tags
// (Azure allows 50).
const maxTags = 50

// Subscriptions lists the subscriptions the identity can read in tenantID.
func (r *Reader) Subscriptions(ctx context.Context, tenantID string) ([]Subscription, error) {
	var out []Subscription
	err := r.C.GetPages(ctx, "/subscriptions", q(arm.APIVersionResources), func(raw json.RawMessage) error {
		var s Subscription
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("subscription does not decode: %w", err)
		}
		if !IsGUID(s.SubscriptionID) || (s.TenantID != "" && !strings.EqualFold(s.TenantID, tenantID)) {
			return nil
		}
		s.SubscriptionID = strings.ToLower(s.SubscriptionID)
		s.Tags = boundTags(s.Tags)
		out = append(out, s)
		return nil
	})
	return out, err
}

func boundTags(t map[string]string) map[string]string {
	if len(t) <= maxTags {
		return t
	}
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, k := range keys[:maxTags] {
		out[k] = t[k]
	}
	return out
}

// Assignment is a role assignment of the identity.
type Assignment struct {
	RoleDefinitionID string
	Scope            string
	PrincipalType    string
}

// RoleAssignments lists the identity's own role assignments at, above and
// below the subscription (assignedTo includes its groups).
func (r *Reader) RoleAssignments(ctx context.Context, subscriptionID string) ([]Assignment, error) {
	oid := r.C.ObjectID()
	if oid == "" {
		return nil, fmt.Errorf("the identity's object ID is not known yet")
	}
	v := q(arm.APIVersionAuthorization)
	v.Set("$filter", fmt.Sprintf("assignedTo('%s')", oid))
	var out []Assignment
	err := r.C.GetPages(ctx, "/subscriptions/"+subscriptionID+"/providers/Microsoft.Authorization/roleAssignments", v, func(raw json.RawMessage) error {
		var a struct {
			Properties struct {
				RoleDefinitionID string `json:"roleDefinitionId"`
				Scope            string `json:"scope"`
				PrincipalType    string `json:"principalType"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			return fmt.Errorf("role assignment does not decode: %w", err)
		}
		out = append(out, Assignment{RoleDefinitionID: a.Properties.RoleDefinitionID, Scope: a.Properties.Scope, PrincipalType: a.Properties.PrincipalType})
		return nil
	})
	return out, err
}

// Permission is one permission block of a role definition.
type Permission struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"notActions"`
	DataActions    []string `json:"dataActions"`
	NotDataActions []string `json:"notDataActions"`
}

// RoleDefinition is what the self-check reads of a role.
type RoleDefinition struct {
	ID          string
	Name        string // the role's GUID
	RoleName    string
	Type        string
	Permissions []Permission
}

// RoleDefinition reads a role definition by its ID as an assignment names
// it (/subscriptions/<s>/providers/Microsoft.Authorization/roleDefinitions/<g>,
// or the same under a management group or the root).
func (r *Reader) RoleDefinition(ctx context.Context, id string) (RoleDefinition, error) {
	var d struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Properties struct {
			RoleName    string       `json:"roleName"`
			Type        string       `json:"type"`
			Permissions []Permission `json:"permissions"`
		} `json:"properties"`
	}
	if err := r.C.Get(ctx, id, q(arm.APIVersionAuthorization), &d); err != nil {
		return RoleDefinition{}, err
	}
	return RoleDefinition{ID: d.ID, Name: strings.ToLower(d.Name), RoleName: d.Properties.RoleName, Type: d.Properties.Type, Permissions: d.Properties.Permissions}, nil
}

// KubernetesVersions lists the AKS minor versions supported in a location,
// with their support plans.
func (r *Reader) KubernetesVersions(ctx context.Context, subscriptionID, location string) (map[string][]string, error) {
	var v struct {
		Values []struct {
			Version      string `json:"version"`
			IsPreview    bool   `json:"isPreview"`
			Capabilities struct {
				SupportPlan []string `json:"supportPlan"`
			} `json:"capabilities"`
		} `json:"values"`
	}
	path := "/subscriptions/" + subscriptionID + "/providers/Microsoft.ContainerService/locations/" + location + "/kubernetesVersions"
	if err := r.C.Get(ctx, path, q(arm.APIVersionContainerSvc), &v); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, x := range v.Values {
		if !x.IsPreview {
			out[x.Version] = x.Capabilities.SupportPlan
		}
	}
	return out, nil
}
