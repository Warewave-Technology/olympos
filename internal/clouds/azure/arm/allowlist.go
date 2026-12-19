// Package arm is the one way Olympos reaches Azure for Clouds (SPEC §22.3,
// docs/security-model.md › Clouds: the outbound Azure identity). Every
// request goes through Check before a byte leaves the process: a positive
// list of method, path, api-version and query parameters, and no path
// segment that starts with "list".
package arm

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Host is the only host Clouds calls (Azure public cloud).
const Host = "management.azure.com"

// Limits of a request.
const (
	maxSegments  = 32
	maxPostBody  = 64 << 10
	maxSkipToken = 4096
)

// API versions, fixed per row (SPEC §22.3).
const (
	APIVersionResources      = "2022-12-01" // tenants, subscriptions
	APIVersionAuthorization  = "2022-04-01" // roleAssignments, roleDefinitions
	APIVersionResourceGraph  = "2021-03-01"
	APIVersionContainerSvc   = "2024-02-01" // kubernetesVersions
	APIVersionSecurity       = "2024-01-01" // Defender pricings (C2)
	APIVersionActivityLog    = "2015-04-01" // Activity Log (C2)
	APIVersionCostManagement = "2025-03-01" // Cost Management query and forecast (C3)
	APIVersionConsumption    = "2024-08-01" // Consumption budgets (C3)
	guid                     = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
	armName                  = `[a-z0-9_()-][a-z0-9._()-]{0,89}`
	location                 = `[a-z0-9]{1,40}`
	skipTokenParam           = "$skiptoken"
	filterParam              = "$filter"
	assignedToFilterTemplate = "assignedTo('%s')"
)

// rule is one row of the allowlist.
type rule struct {
	method     string
	path       *regexp.Regexp // matched against the lower-cased path
	apiVersion string
	skipToken  bool // may carry $skiptoken (or $skipToken)
	ownFilter  bool // must carry $filter=assignedTo('<own object id>')
	timeFilter bool // must carry $filter=<a time range, nothing else>
	what       string
}

func path(p string) *regexp.Regexp { return regexp.MustCompile(`^` + p + `$`) }

// rules is the allowlist of milestones C1 to C3; it changes here and in
// docs/security-model.md, nowhere else.
var rules = []rule{
	{method: http.MethodGet, path: path(`/tenants`), apiVersion: APIVersionResources, skipToken: true, what: "tenants"},
	{method: http.MethodGet, path: path(`/subscriptions`), apiVersion: APIVersionResources, skipToken: true, what: "subscriptions"},
	{method: http.MethodGet, path: path(`/subscriptions/` + guid + `/providers/microsoft\.authorization/roleassignments`),
		apiVersion: APIVersionAuthorization, skipToken: true, ownFilter: true, what: "own role assignments"},
	{method: http.MethodGet, path: path(`(/subscriptions/` + guid + `|/providers/microsoft\.management/managementgroups/` + armName + `)?/providers/microsoft\.authorization/roledefinitions/` + guid),
		apiVersion: APIVersionAuthorization, what: "a role definition"},
	{method: http.MethodGet, path: path(`/subscriptions/` + guid + `/providers/microsoft\.containerservice/locations/` + location + `/kubernetesversions`),
		apiVersion: APIVersionContainerSvc, what: "AKS versions"},
	{method: http.MethodPost, path: path(`/providers/microsoft\.resourcegraph/resources`), apiVersion: APIVersionResourceGraph, what: "Resource Graph"},
	// C2: posture.
	{method: http.MethodGet, path: path(`/subscriptions/` + guid + `/providers/microsoft\.security/pricings`),
		apiVersion: APIVersionSecurity, what: "Defender plans"},
	{method: http.MethodGet, path: path(`/subscriptions/` + guid + `/providers/microsoft\.insights/eventtypes/management/values`),
		apiVersion: APIVersionActivityLog, skipToken: true, timeFilter: true, what: "the Activity Log"},
	// C3: cost. Cost Management pages a query by POSTing it again to its
	// nextLink, which carries $skiptoken.
	{method: http.MethodPost, path: path(`/subscriptions/` + guid + `/providers/microsoft\.costmanagement/query`),
		apiVersion: APIVersionCostManagement, skipToken: true, what: "cost"},
	{method: http.MethodPost, path: path(`/subscriptions/` + guid + `/providers/microsoft\.costmanagement/forecast`),
		apiVersion: APIVersionCostManagement, what: "the cost forecast"},
	{method: http.MethodGet, path: path(`/subscriptions/` + guid + `/providers/microsoft\.consumption/budgets`),
		apiVersion: APIVersionConsumption, skipToken: true, what: "Azure budgets"},
}

// timeRange is the only $filter the Activity Log is read with: a window of
// event times in UTC, as Olympos writes it.
var timeRange = regexp.MustCompile(`^eventTimestamp ge '\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z' and eventTimestamp le '\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z'$`)

// ActivityLogFilter is the $filter of an Activity Log read from..to.
func ActivityLogFilter(from, to string) string {
	return "eventTimestamp ge '" + from + "' and eventTimestamp le '" + to + "'"
}

// plainPath is what a path may hold at all: letters, digits and the
// punctuation of ARM names and IDs.
var plainPath = regexp.MustCompile(`^[A-Za-z0-9/._()-]+$`)

// Refused is the error of a request the allowlist does not name.
type Refused struct {
	Method, URL, Why string
}

func (e *Refused) Error() string {
	return fmt.Sprintf("clouds allowlist refused %s %s: %s", e.Method, e.URL, e.Why)
}

// Check reports whether req is on the allowlist. ownObjectID is the Clouds
// identity's object ID: the only principal whose role assignments may be
// read. It returns a *Refused for anything else.
func Check(req *http.Request, ownObjectID string) error {
	u := req.URL
	refuse := func(why string) error {
		shown := ""
		if u != nil {
			shown = (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
		}
		return &Refused{Method: req.Method, URL: shown, Why: why}
	}
	if u == nil {
		return refuse("no URL")
	}
	// Scheme, host, port, user info, fragment.
	if u.Scheme != "https" {
		return refuse("not https")
	}
	if u.Opaque != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return refuse("opaque URL, user info or fragment")
	}
	if u.Hostname() != Host || (u.Port() != "" && u.Port() != "443") {
		return refuse("host is not " + Host)
	}
	if req.Host != "" && req.Host != u.Host {
		return refuse("Host header differs from the URL")
	}
	// Path shape.
	if u.RawPath != "" || !plainPath.MatchString(u.Path) {
		return refuse("encoded or unexpected characters in the path")
	}
	segs := strings.Split(u.Path, "/")
	if segs[0] != "" || len(segs) < 2 || len(segs)-1 > maxSegments {
		return refuse("path shape")
	}
	for _, s := range segs[1:] {
		if s == "" || s == "." || s == ".." {
			return refuse("empty, . or .. segment")
		}
		// No list* action, whatever the method and whatever row matches.
		if strings.HasPrefix(strings.ToLower(s), "list") {
			return refuse("a list segment (" + s + ")")
		}
	}
	// Method and path.
	lower := strings.ToLower(u.Path)
	var r *rule
	for i := range rules {
		if rules[i].method == req.Method && rules[i].path.MatchString(lower) {
			r = &rules[i]
			break
		}
	}
	if r == nil {
		return refuse("no allowlist row for this method and path")
	}
	// Query.
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return refuse("query does not parse")
	}
	skip := 0
	for k, vs := range q {
		if len(vs) != 1 {
			return refuse("repeated query parameter " + k)
		}
		v := vs[0]
		switch {
		case k == "api-version":
			if v != r.apiVersion {
				return refuse("api-version is not " + r.apiVersion)
			}
		case r.skipToken && strings.EqualFold(k, skipTokenParam):
			skip++
			if v == "" || len(v) > maxSkipToken || !printable(v) {
				return refuse("$skiptoken shape")
			}
		case r.ownFilter && k == filterParam:
			if ownObjectID == "" || v != fmt.Sprintf(assignedToFilterTemplate, ownObjectID) {
				return refuse("$filter is not assignedTo(<own object id>)")
			}
		case r.timeFilter && k == filterParam:
			if !timeRange.MatchString(v) {
				return refuse("$filter is not a time range")
			}
		default:
			return refuse("query parameter " + k + " is not allowed here")
		}
	}
	if _, ok := q["api-version"]; !ok {
		return refuse("no api-version")
	}
	if skip > 1 {
		return refuse("two skip tokens")
	}
	if _, ok := q[filterParam]; (r.ownFilter || r.timeFilter) && !ok {
		return refuse("no $filter")
	}
	// Body.
	switch req.Method {
	case http.MethodGet:
		if req.ContentLength != 0 || (req.Body != nil && req.Body != http.NoBody) {
			return refuse("a body on GET")
		}
	case http.MethodPost:
		if req.ContentLength <= 0 || req.ContentLength > maxPostBody {
			return refuse("POST body must be 1 byte to 64 KiB")
		}
	}
	return nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
