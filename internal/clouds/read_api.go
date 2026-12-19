package clouds

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/environment"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Attention badges of a subscription.
const (
	AttentionAKSNotInOlympos  = "aks_not_in_olympos"
	AttentionMissingRole      = "missing_role"
	AttentionPartlyCollected  = "partly_collected"
	AttentionCollectionFailed = "collection_failed"
)

// SubscriptionRow is a row of the overview.
type SubscriptionRow struct {
	SubscriptionID     string                  `json:"subscription_id"`
	Name               string                  `json:"name"`
	Environment        environment.Environment `json:"environment"`
	Tags               map[string]string       `json:"tags"`
	Resources          int                     `json:"resources"`
	AKSInOlympos       int                     `json:"aks_in_olympos"`
	AKSNotInOlympos    int                     `json:"aks_not_in_olympos"`
	Roles              azure.Roles             `json:"roles"`
	Attention          []string                `json:"attention"`
	LastInventoryAt    *time.Time              `json:"last_inventory_at,omitempty"`
	LastInventoryError string                  `json:"last_inventory_error,omitempty"`
	// Posture (C2): open findings not accepted, by severity; exposed
	// resources; Defender's secure score; each source's state.
	Findings       Severities        `json:"findings"`
	Exposed        int               `json:"exposed"`
	SecureScore    *float64          `json:"secure_score,omitempty"`
	SecureScoreMax *float64          `json:"secure_score_max,omitempty"`
	PostureSources map[string]string `json:"posture_sources"`
	PostureAt      *time.Time        `json:"posture_at,omitempty"`
	PostureStatus  string            `json:"posture_status,omitempty"`
	PostureError   string            `json:"posture_error,omitempty"`
	// Cost (C3): this month to the last day with data, the same days of
	// the month before, the month's forecast and the budget.
	Cost *CostRow `json:"cost,omitempty"`

	id     uuid.UUID
	status string
	labels map[string]string
}

// sub is a monitored subscription the caller may read.
type sub struct {
	SubscriptionRow
}

// clusterRef is an enrolled cluster an AKS cluster is matched to.
type clusterRef struct {
	ID     uuid.UUID
	Name   string
	Labels map[string]string
}

// nodeGroups maps (subscription, node resource group) to the enrolled
// clusters whose nodes are in it (SPEC §22.5).
func nodeGroups(ctx context.Context, q store.Querier) (map[string]clusterRef, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT c.id, c.name, c.labels, n.provider_id FROM nodes n JOIN clusters c ON c.id = n.cluster_id
		WHERE n.provider_id LIKE 'azure://%' AND c.status <> 'revoked'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]clusterRef{}
	for rows.Next() {
		var c clusterRef
		var pid string
		if err := rows.Scan(&c.ID, &c.Name, &c.Labels, &pid); err != nil {
			return nil, err
		}
		if s, g, ok := azure.NodeGroup(pid); ok {
			out[s+"|"+g] = c
		}
	}
	return out, rows.Err()
}

// readable lists the monitored subscriptions the caller may read.
func (a *API) readable(ctx context.Context, s *authz.Subject) ([]sub, error) {
	rows, err := a.DB.Query(ctx, `SELECT cs.id, cs.subscription_id, cs.name, cs.tags, cs.roles, cs.last_inventory_at, cs.last_inventory_status,
		  cs.last_inventory_error,
		  (SELECT count(*) FROM cloud_resources r WHERE r.subscription_id = cs.id AND r.deleted_at IS NULL),
		  cs.secure_score, cs.secure_score_max, cs.posture_sources, cs.posture_at, cs.posture_status, cs.posture_error,
		  f.high, f.medium, f.low, f.exposed
		FROM cloud_subscriptions cs JOIN cloud_connections cc ON cc.id = cs.connection_id
		LEFT JOIN LATERAL (SELECT count(*) FILTER (WHERE severity = 'high') AS high, count(*) FILTER (WHERE severity = 'medium') AS medium,
		    count(*) FILTER (WHERE severity = 'low') AS low, count(DISTINCT resource_id) FILTER (WHERE exposed) AS exposed
		  FROM cloud_findings WHERE subscription_id = cs.id AND state = 'open' AND (accepted_until IS NULL OR accepted_until <= now())) f ON true
		WHERE cc.provider = 'azure' AND cs.monitored AND cs.gone_at IS NULL ORDER BY lower(cs.name), cs.subscription_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sub
	for rows.Next() {
		var x sub
		if err := rows.Scan(&x.id, &x.SubscriptionID, &x.Name, &x.Tags, &x.Roles, &x.LastInventoryAt, &x.status, &x.LastInventoryError, &x.Resources,
			&x.SecureScore, &x.SecureScoreMax, &x.PostureSources, &x.PostureAt, &x.PostureStatus, &x.PostureError,
			&x.Findings.High, &x.Findings.Medium, &x.Findings.Low, &x.Exposed); err != nil {
			return nil, err
		}
		if x.Tags == nil {
			x.Tags = map[string]string{}
		}
		x.labels = authz.SubscriptionLabels(x.SubscriptionID, x.Tags)
		if !s.Can(authz.PermRead, x.labels) {
			continue
		}
		x.Environment = environment.Classify(x.labels)
		out = append(out, x)
	}
	return out, rows.Err()
}

// AKSView is an AKS cluster on a subscription's Overview.
type AKSView struct {
	ResourceID     string       `json:"resource_id"`
	Name           string       `json:"name"`
	ResourceGroup  string       `json:"resource_group"`
	Location       string       `json:"location"`
	InOlympos      bool         `json:"in_olympos"`
	OlymposCluster *ClusterLink `json:"olympos_cluster,omitempty"`
	*azure.AKS
}

// ClusterLink names an enrolled cluster the caller may read.
type ClusterLink struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

func (a *API) aks(ctx context.Context, s *authz.Subject, id uuid.UUID, groups map[string]clusterRef, subID string) ([]AKSView, error) {
	rows, err := a.DB.Query(ctx, `SELECT resource_id, name, resource_group, location, props FROM cloud_resources
		WHERE subscription_id = $1 AND type = $2 AND deleted_at IS NULL ORDER BY lower(name)`, id, azure.AKSType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AKSView{}
	for rows.Next() {
		var v AKSView
		var p azure.AKS
		if err := rows.Scan(&v.ResourceID, &v.Name, &v.ResourceGroup, &v.Location, &p); err != nil {
			return nil, err
		}
		v.AKS = &p
		if c, ok := groups[subID+"|"+strings.ToLower(p.NodeResourceGroup)]; ok && p.NodeResourceGroup != "" {
			v.InOlympos = true
			if s == nil || s.Can(authz.PermRead, c.Labels) {
				v.OlymposCluster = &ClusterLink{ID: c.ID, Name: c.Name}
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (a *API) attention(x *sub, aks []AKSView) {
	x.Attention = []string{}
	for _, k := range aks {
		if k.InOlympos {
			x.AKSInOlympos++
		} else {
			x.AKSNotInOlympos++
		}
	}
	if x.AKSNotInOlympos > 0 {
		x.Attention = append(x.Attention, AttentionAKSNotInOlympos)
	}
	if !x.Roles.Reader {
		x.Attention = append(x.Attention, AttentionMissingRole)
	}
	switch x.status {
	case "partial":
		x.Attention = append(x.Attention, AttentionPartlyCollected)
	case "failed":
		x.Attention = append(x.Attention, AttentionCollectionFailed)
	}
}

// visibleWriteRoles: admins see every write-capable role; others those on
// a management group, the root, or a subscription they read.
func visibleWriteRoles(s *authz.Subject, all []azure.WriteRole, subs []sub) []azure.WriteRole {
	if s.CanGlobal(authz.PermAdmin) {
		return all
	}
	out := []azure.WriteRole{}
	for _, w := range all {
		sc := strings.ToLower(w.Scope)
		if !strings.HasPrefix(sc, "/subscriptions/") {
			out = append(out, w)
			continue
		}
		for _, x := range subs {
			if strings.HasPrefix(sc+"/", "/subscriptions/"+x.SubscriptionID+"/") {
				out = append(out, w)
				break
			}
		}
	}
	return out
}

// SubscriptionList is GET /clouds/azure/subscriptions.
type SubscriptionList struct {
	Connected   bool              `json:"connected"`
	WriteRoles  []azure.WriteRole `json:"write_roles"`
	KPIs        KPIs              `json:"kpis"`
	InventoryAt *time.Time        `json:"inventory_at,omitempty"`
	Items       []SubscriptionRow `json:"items"`
}

// KPIs of the overview (C1: inventory; C2: posture).
type KPIs struct {
	Subscriptions   int      `json:"subscriptions"`
	Resources       int      `json:"resources"`
	AKSNotInOlympos int      `json:"aks_not_in_olympos"`
	Exposed         int      `json:"exposed"`
	HighFindings    int      `json:"high_findings"`
	Cost            *CostKPI `json:"cost,omitempty"`
}

// CostRow is a subscription's cost on the overview.
type CostRow struct {
	Status        string      `json:"status"`
	Currency      string      `json:"currency,omitempty"`
	UpTo          string      `json:"up_to,omitempty"`
	MTD           float64     `json:"mtd"`
	LastMonthSame float64     `json:"last_month_same_days"`
	Forecast      *float64    `json:"forecast,omitempty"`
	Budget        *CostBudget `json:"budget,omitempty"`
}

// CostKPI sums the overview's subscriptions when their cost is in one
// currency.
type CostKPI struct {
	Currency      string  `json:"currency"`
	MTD           float64 `json:"mtd"`
	LastMonthSame float64 `json:"last_month_same_days"`
	Forecast      float64 `json:"forecast"`
	Budget        float64 `json:"budget"`
}

// AttentionForecastOverBudget: the month's forecast is above the budget.
const AttentionForecastOverBudget = "forecast_over_budget"

// costRow reads a subscription's cost for the overview; nil before its
// first cost run.
func (a *API) costRow(ctx context.Context, x *sub) error {
	var status string
	if err := a.DB.QueryRow(ctx, `SELECT cost_status FROM cloud_subscriptions WHERE id = $1`, x.id).Scan(&status); err != nil {
		return err
	}
	if status == "" {
		return nil
	}
	s, err := LoadCostSummary(ctx, a.DB, x.id, x.SubscriptionID, MetricCostActual)
	if err != nil {
		return err
	}
	c := &CostRow{Status: status, Currency: s.Currency, MTD: round2(s.MTD), LastMonthSame: round2(s.LastMonthSame)}
	if s.UpTo != nil {
		c.UpTo = s.UpTo.Format("2006-01-02")
	}
	if s.ForecastByDay != nil {
		c.Forecast = ptr(s.Forecast())
	}
	if s.BudgetAmount > 0 {
		c.Budget = &CostBudget{Source: s.BudgetSource, Name: s.BudgetName, Amount: round2(s.BudgetAmount)}
		if c.Forecast != nil && *c.Forecast > s.BudgetAmount {
			x.Attention = append(x.Attention, AttentionForecastOverBudget)
		}
	}
	x.Cost = c
	return nil
}

// Severities counts findings by severity.
type Severities struct {
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
}

func (a *API) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := httpx.Subject(r)
	qv := r.URL.Query()
	attn := qv.Get("attention")
	switch attn {
	case "", AttentionAKSNotInOlympos, AttentionMissingRole, AttentionPartlyCollected, AttentionCollectionFailed, AttentionForecastOverBudget:
	default:
		httpx.FieldErrors(w, "Invalid filter.", map[string]string{"attention": "Unknown attention."})
		return
	}
	out := SubscriptionList{WriteRoles: []azure.WriteRole{}, Items: []SubscriptionRow{}}
	c, err := LoadConnection(ctx, a.DB)
	if errors.Is(err, ErrNotConnected) {
		httpx.JSON(w, http.StatusOK, out)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	out.Connected = true
	subs, err := a.readable(ctx, s)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	out.WriteRoles = visibleWriteRoles(s, c.WriteRoles, subs)
	groups, err := nodeGroups(ctx, a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	mixed := false
	text := strings.ToLower(strings.TrimSpace(qv.Get("q")))
	env := strings.ToLower(strings.TrimSpace(qv.Get("env")))
	for i := range subs {
		x := &subs[i]
		aks, err := a.aks(ctx, s, x.id, groups, x.SubscriptionID)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		a.attention(x, aks)
		if err := a.costRow(ctx, x); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		if text != "" && !strings.Contains(strings.ToLower(x.Name), text) && !strings.Contains(x.SubscriptionID, text) {
			continue
		}
		if env != "" && strings.ToLower(x.Environment.Label) != env {
			continue
		}
		if attn != "" && !contains(x.Attention, attn) {
			continue
		}
		out.KPIs.Subscriptions++
		out.KPIs.Resources += x.Resources
		out.KPIs.AKSNotInOlympos += x.AKSNotInOlympos
		out.KPIs.Exposed += x.Exposed
		out.KPIs.HighFindings += x.Findings.High
		if c := x.Cost; c != nil && c.Currency != "" {
			switch {
			case out.KPIs.Cost == nil && !mixed:
				out.KPIs.Cost = &CostKPI{Currency: c.Currency}
				fallthrough
			case out.KPIs.Cost != nil && out.KPIs.Cost.Currency == c.Currency:
				k := out.KPIs.Cost
				k.MTD, k.LastMonthSame = round2(k.MTD+c.MTD), round2(k.LastMonthSame+c.LastMonthSame)
				if c.Forecast != nil {
					k.Forecast = round2(k.Forecast + *c.Forecast)
				}
				if c.Budget != nil {
					k.Budget = round2(k.Budget + c.Budget.Amount)
				}
			default:
				out.KPIs.Cost, mixed = nil, true // several currencies: no sum
			}
		}
		if x.LastInventoryAt != nil && (out.InventoryAt == nil || x.LastInventoryAt.Before(*out.InventoryAt)) {
			out.InventoryAt = x.LastInventoryAt
		}
		out.Items = append(out.Items, x.SubscriptionRow)
	}
	httpx.JSON(w, http.StatusOK, out)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// findReadable is the subscription of the URL when the caller may read it.
func (a *API) findReadable(w http.ResponseWriter, r *http.Request) (*sub, bool) {
	want := strings.ToLower(chi.URLParam(r, "subscriptionId"))
	if !azure.IsGUID(want) {
		httpx.NotFound(w)
		return nil, false
	}
	subs, err := a.readable(r.Context(), httpx.Subject(r))
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return nil, false
	}
	for i := range subs {
		if subs[i].SubscriptionID == want {
			return &subs[i], true
		}
	}
	httpx.NotFound(w)
	return nil, false
}

// Count is a value and how many resources have it.
type Count struct {
	Key       string `json:"key"`
	Resources int    `json:"resources"`
}

// RunView is an inventory run.
type RunView struct {
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Status     string     `json:"status"`
	Error      string     `json:"error,omitempty"`
	Resources  int        `json:"resources"`
	Added      int        `json:"added"`
	Changed    int        `json:"changed"`
	Removed    int        `json:"removed"`
}

// SubscriptionView is GET /clouds/azure/subscriptions/{id}.
type SubscriptionView struct {
	SubscriptionRow
	State string `json:"state"`
	// C2: Defender plans (name → Free or Standard; absent without
	// Defender) and the risky changes of the last 7 days.
	DefenderPlans map[string]string `json:"defender_plans,omitempty"`
	RiskyChanges7 int               `json:"risky_changes_7d"`
	ChangesAt     *time.Time        `json:"changes_at,omitempty"`
	ChangesStatus string            `json:"changes_status,omitempty"`
	ChangesError  string            `json:"changes_error,omitempty"`
	Locations     []Count           `json:"locations"`
	Types         []Count           `json:"types"`
	AKS           []AKSView         `json:"aks"`
	Runs          []RunView         `json:"runs"`
}

func (a *API) getSubscription(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	x, ok := a.findReadable(w, r)
	if !ok {
		return
	}
	groups, err := nodeGroups(ctx, a.DB)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	v := SubscriptionView{Locations: []Count{}, Types: []Count{}, Runs: []RunView{}}
	if v.AKS, err = a.aks(ctx, httpx.Subject(r), x.id, groups, x.SubscriptionID); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.attention(x, v.AKS)
	if err := a.costRow(ctx, x); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	v.SubscriptionRow = x.SubscriptionRow
	if err := a.DB.QueryRow(ctx, `SELECT state, defender_plans, changes_at, changes_status, changes_error,
		  (SELECT count(*) FROM cloud_changes c WHERE c.subscription_id = $1 AND c.at > now() - interval '7 days')
		FROM cloud_subscriptions WHERE id = $1`, x.id).Scan(&v.State, &v.DefenderPlans, &v.ChangesAt, &v.ChangesStatus, &v.ChangesError, &v.RiskyChanges7); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	for col, dst := range map[string]*[]Count{"location": &v.Locations, "type": &v.Types} {
		rows, err := a.DB.Query(ctx, `SELECT `+col+`, count(*) FROM cloud_resources WHERE subscription_id = $1 AND deleted_at IS NULL
			GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 50`, x.id)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		for rows.Next() {
			var c Count
			if err := rows.Scan(&c.Key, &c.Resources); err != nil {
				rows.Close()
				httpx.Internal(w, r, a.Log, err)
				return
			}
			*dst = append(*dst, c)
		}
		rows.Close()
	}
	rows, err := a.DB.Query(ctx, `SELECT started_at, finished_at, status, error, resources, added, changed, removed
		FROM cloud_inventory_runs WHERE subscription_id = $1 ORDER BY started_at DESC LIMIT 10`, x.id)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var rv RunView
		if err := rows.Scan(&rv.StartedAt, &rv.FinishedAt, &rv.Status, &rv.Error, &rv.Resources, &rv.Added, &rv.Changed, &rv.Removed); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		v.Runs = append(v.Runs, rv)
	}
	httpx.JSON(w, http.StatusOK, v)
}

// ResourceView is a row of the Inventory tab.
type ResourceView struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Type          string            `json:"type"`
	ResourceGroup string            `json:"resource_group"`
	Location      string            `json:"location"`
	Kind          string            `json:"kind"`
	SKU           string            `json:"sku"`
	Tags          map[string]string `json:"tags"`
	FirstSeen     time.Time         `json:"first_seen"`
	DeletedAt     *time.Time        `json:"deleted_at,omitempty"`
}

var sortColumns = map[string]string{"name": "lower(name)", "type": "type", "resource_group": "lower(resource_group)", "location": "location", "first_seen": "first_seen_at"}

func (a *API) listResources(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	x, ok := a.findReadable(w, r)
	if !ok {
		return
	}
	qv := r.URL.Query()
	f := map[string]string{}
	page, perPage := 1, 50
	if v := qv.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000000 {
			f["page"] = "From 1 to 1,000,000."
		}
		page = n
	}
	if v := qv.Get("per_page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || (n != 25 && n != 50 && n != 100) {
			f["per_page"] = "25, 50 or 100."
		}
		perPage = n
	}
	sortBy := qv.Get("sort")
	if sortBy == "" {
		sortBy = "name"
	}
	col, ok := sortColumns[sortBy]
	if !ok {
		f["sort"] = "name, type, resource_group, location or first_seen."
	}
	dir := strings.ToLower(qv.Get("dir"))
	if dir == "" {
		dir = "asc"
	}
	if dir != "asc" && dir != "desc" {
		f["dir"] = "asc or desc."
	}
	deleted := qv.Get("deleted") == "true"
	for k, n := range map[string]int{"q": 200, "type": 200, "resource_group": 90, "location": 64} {
		if len(qv.Get(k)) > n {
			f[k] = "Too long."
		}
	}
	if len(f) > 0 {
		httpx.FieldErrors(w, "Invalid filter or page.", f)
		return
	}
	where := `subscription_id = $1 AND deleted_at IS NULL`
	if deleted {
		where = `subscription_id = $1 AND deleted_at IS NOT NULL`
	}
	args := []any{x.id}
	add := func(cond string, v any) {
		args = append(args, v)
		where += " AND " + strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args)))
	}
	if v := strings.TrimSpace(qv.Get("q")); v != "" {
		add(`(strpos(lower(name), ?) > 0 OR strpos(lower(resource_group), ?) > 0 OR strpos(resource_id, ?) > 0)`, strings.ToLower(v))
	}
	if v := qv.Get("type"); v != "" {
		add(`type = ?`, strings.ToLower(v))
	}
	if v := qv.Get("resource_group"); v != "" {
		add(`lower(resource_group) = ?`, strings.ToLower(v))
	}
	if v := qv.Get("location"); v != "" {
		add(`location = ?`, strings.ToLower(v))
	}
	var total int
	if err := a.DB.QueryRow(ctx, `SELECT count(*) FROM cloud_resources WHERE `+where, args...).Scan(&total); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	args = append(args, perPage, (page-1)*perPage)
	rows, err := a.DB.Query(ctx, `SELECT resource_id, name, type, resource_group, location, kind, sku, tags, first_seen_at, deleted_at
		FROM cloud_resources WHERE `+where+` ORDER BY `+col+` `+dir+`, resource_id LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	items := []ResourceView{}
	for rows.Next() {
		var v ResourceView
		if err := rows.Scan(&v.ID, &v.Name, &v.Type, &v.ResourceGroup, &v.Location, &v.Kind, &v.SKU, &v.Tags, &v.FirstSeen, &v.DeletedAt); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		items = append(items, v)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "page": page, "per_page": perPage})
}
