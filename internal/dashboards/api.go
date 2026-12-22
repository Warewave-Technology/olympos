package dashboards

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/firing"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves the dashboards, Metrics home and the Prometheus alerts under
// /metrics (M2, SPEC §23.5). Read: viewer and up, scoped by cluster labels;
// a cluster outside the caller's scope answers 404. Mounted through
// promread.API.More.
type API struct {
	DB        *store.DB
	Log       *slog.Logger
	Set       *Set
	Reader    Querier
	Instances *promread.Service
	Agents    promread.Agents
	Limits    promread.Limits
	Now       func() time.Time
}

// Mount adds the routes to the /metrics group.
func (a *API) Mount(r chi.Router) {
	r.Get("/dashboards", a.list)
	r.Get("/dashboards/{id}", a.get)
	r.Get("/dashboards/{id}/variables/{name}", a.variable)
	r.Get("/dashboards/{id}/panels/{panel}", a.panel)
	r.Get("/overview", a.overview)
	r.Get("/alerts", a.alerts)
	r.Get("/firing", a.firing)
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Summary is a dashboard without its panels.
type Summary struct {
	ID          string `json:"id"`
	Version     int    `json:"version"`
	Title       string `json:"title"`
	Group       string `json:"group"`
	Description string `json:"description"`
	Layout      string `json:"layout"`
}

func summary(d *Dashboard) Summary {
	return Summary{ID: d.ID, Version: d.Version, Title: d.Title, Group: d.Group, Description: d.Description, Layout: d.Layout}
}

func (a *API) list(w http.ResponseWriter, _ *http.Request) {
	items := []Summary{}
	for _, d := range a.Set.All() {
		items = append(items, summary(d))
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	d, ok := a.Set.Get(chi.URLParam(r, "id"))
	if !ok {
		httpx.NotFound(w)
		return
	}
	httpx.JSON(w, http.StatusOK, d)
}

// principal names who asks, for the per-principal share of a cluster's
// slots.
func principal(r *http.Request) string {
	if s := httpx.Subject(r); s != nil {
		return "user:" + s.Principal.ID.String()
	}
	return "user:?"
}

// cluster reads ?cluster= and answers 404 when it is outside the caller's
// scope (or 422 when it is not a cluster ID).
func (a *API) cluster(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.URL.Query().Get("cluster"))
	if err != nil {
		httpx.FieldErrors(w, "Invalid cluster.", map[string]string{"cluster": "A cluster ID is required."})
		return uuid.Nil, false
	}
	_, visible, err := httpx.CanCluster(r.Context(), a.DB, httpx.Subject(r), id, authz.PermRead)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return uuid.Nil, false
	}
	if !visible {
		httpx.NotFound(w)
		return uuid.Nil, false
	}
	return id, true
}

// values reads var-<name> parameters (repeated for several values).
func values(d *Dashboard, q url.Values) (Values, error) {
	vals := Values{}
	for k, vs := range q {
		name, ok := strings.CutPrefix(k, "var-")
		if !ok {
			continue
		}
		vals[name] = vs
	}
	return CheckValues(d, vals)
}

var relRe = regexp.MustCompile(`^now(?:-([0-9]{1,4})([smhdw]))?$`)

// ParseTime reads RFC 3339, a Unix time in seconds, "now" or "now-6h".
func ParseTime(s string, now time.Time) (time.Time, bool) {
	if m := relRe.FindStringSubmatch(s); m != nil {
		if m[1] == "" {
			return now, true
		}
		n, _ := strconv.Atoi(m[1])
		unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
		return now.Add(-time.Duration(n) * unit), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 && n < 1<<40 {
		return time.Unix(n, 0), true
	}
	return time.Time{}, false
}

// timeRange reads from and to (default the last 6 h).
func (a *API) timeRange(w http.ResponseWriter, r *http.Request) (time.Time, time.Time, bool) {
	now := a.now()
	from, to := now.Add(-6*time.Hour), now
	var ok bool
	if s := r.URL.Query().Get("from"); s != "" {
		if from, ok = ParseTime(s, now); !ok {
			httpx.FieldErrors(w, "Invalid range.", map[string]string{"from": "RFC 3339, a Unix time, now or now-6h."})
			return from, to, false
		}
	}
	if s := r.URL.Query().Get("to"); s != "" {
		if to, ok = ParseTime(s, now); !ok {
			httpx.FieldErrors(w, "Invalid range.", map[string]string{"to": "RFC 3339, a Unix time, now or now-6h."})
			return from, to, false
		}
	}
	if !to.After(from) {
		httpx.FieldErrors(w, "Invalid range.", map[string]string{"from": "The range must end after it starts."})
		return from, to, false
	}
	return from, to, true
}

func (a *API) panel(w http.ResponseWriter, r *http.Request) {
	d, ok := a.Set.Get(chi.URLParam(r, "id"))
	if !ok {
		httpx.NotFound(w)
		return
	}
	p, ok := d.Panel(chi.URLParam(r, "panel"))
	if !ok {
		httpx.NotFound(w)
		return
	}
	if d.Layout == "tv" {
		a.fanPanel(w, r, d, p)
		return
	}
	cluster, ok := a.cluster(w, r)
	if !ok {
		return
	}
	vals, err := values(d, r.URL.Query())
	if err != nil {
		httpx.FieldErrors(w, "Invalid variables.", map[string]string{"variables": err.Error()})
		return
	}
	from, to, ok := a.timeRange(w, r)
	if !ok {
		return
	}
	data, err := RunPanel(r.Context(), a.Reader, PanelRequest{Dashboard: d, Panel: p, Cluster: cluster, Principal: principal(r),
		From: from, To: to, Values: vals})
	if err != nil {
		promread.WriteError(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, data)
}

// variable answers a variable's values on a cluster (label_values).
func (a *API) variable(w http.ResponseWriter, r *http.Request) {
	d, ok := a.Set.Get(chi.URLParam(r, "id"))
	if !ok {
		httpx.NotFound(w)
		return
	}
	v, ok := d.Variable(chi.URLParam(r, "name"))
	if !ok {
		httpx.NotFound(w)
		return
	}
	cluster, ok := a.cluster(w, r)
	if !ok {
		return
	}
	vals, err := values(d, r.URL.Query())
	if err != nil {
		httpx.FieldErrors(w, "Invalid variables.", map[string]string{"variables": err.Error()})
		return
	}
	m := labelValues.FindStringSubmatch(v.Query)
	selector, err := Interpolate(m[1], d, vals)
	if err != nil {
		httpx.FieldErrors(w, "Invalid variables.", map[string]string{"variables": "Choose the variables this one depends on first."})
		return
	}
	now := a.now()
	ans, err := a.Reader.Do(r.Context(), promread.Query{Cluster: cluster, Principal: principal(r), Endpoint: promread.EPLabelValues,
		Label: m[2], Match: []string{selector}, Start: now.Add(-time.Hour), End: now})
	if err != nil {
		promread.WriteError(w, r, a.Log, err)
		return
	}
	out := append([]string{}, ans.Values...)
	sort.Strings(out)
	httpx.JSON(w, http.StatusOK, map[string]any{"values": out})
}

// ---------------------------------------------------------------- home

// DataIn is a dashboard's data in one cluster (the daily check).
type DataIn struct {
	ClusterID   uuid.UUID `json:"cluster_id"`
	ClusterName string    `json:"cluster_name"`
	State       string    `json:"state"` // all, some, none
	Missing     []string  `json:"missing"`
	CheckedAt   time.Time `json:"checked_at"`
}

// HomeDashboard is a dashboard on Metrics home.
type HomeDashboard struct {
	Summary
	DataIn []DataIn `json:"data_in"`
}

// HomeCluster is a row of Metrics home's Prometheus per cluster.
type HomeCluster struct {
	ClusterID    uuid.UUID          `json:"cluster_id"`
	ClusterName  string             `json:"cluster_name"`
	Env          string             `json:"env"`
	Instance     *promread.Instance `json:"instance"`
	TargetsUp    *int               `json:"targets_up"`
	Targets      *int               `json:"targets"`
	AlertsFiring *int               `json:"alerts_firing"`
	// Health: ok, targets_down, not_answering, no_prometheus,
	// agent_offline, update_agent.
	Health string `json:"health"`
	Reason string `json:"reason,omitempty"`
}

// DataState says how much of a dashboard's requirements a cluster has.
func DataState(d *Dashboard, found map[string]bool) (string, []string) {
	met := 0
	var missing []string
	for _, req := range d.Requires {
		ok := false
		for _, n := range req.Any {
			ok = ok || found[n]
		}
		if ok {
			met++
		} else {
			missing = append(missing, req.Any[0])
		}
	}
	switch {
	case met == len(d.Requires):
		return "all", nil
	case met > 0:
		return "some", missing
	}
	return "none", missing
}

func (a *API) overview(w http.ResponseWriter, r *http.Request) {
	ids, err := httpx.ScopedClusters(r.Context(), a.DB, httpx.Subject(r), authz.PermRead)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if c := r.URL.Query().Get("cluster"); c != "" {
		id, ok := a.cluster(w, r)
		if !ok {
			return
		}
		ids = []uuid.UUID{id}
		_ = c
	}
	found, err := a.dataIn(r.Context(), ids)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	insts := []promread.ClusterInstances{}
	if len(ids) > 0 {
		if insts, err = a.Instances.Load(r.Context(), a.Agents, ids); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
	}
	names := map[uuid.UUID]string{}
	for _, ci := range insts {
		names[ci.ClusterID] = ci.ClusterName
	}
	dashes := []HomeDashboard{}
	for _, d := range a.Set.All() {
		if d.Layout != "grid" {
			continue
		}
		hd := HomeDashboard{Summary: summary(d), DataIn: []DataIn{}}
		for _, ci := range insts {
			f, ok := found[ci.ClusterID][d.ID]
			if !ok {
				continue
			}
			state, missing := DataState(d, f.names)
			hd.DataIn = append(hd.DataIn, DataIn{ClusterID: ci.ClusterID, ClusterName: ci.ClusterName, State: state, Missing: missing, CheckedAt: f.at})
		}
		dashes = append(dashes, hd)
	}
	clusters := a.homeClusters(r, insts)
	httpx.JSON(w, http.StatusOK, map[string]any{"dashboards": dashes, "clusters": clusters})
}

type foundSet struct {
	names map[string]bool
	at    time.Time
}

// dataIn reads the daily check of the given clusters.
func (a *API) dataIn(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]map[string]foundSet, error) {
	out := map[uuid.UUID]map[string]foundSet{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := a.DB.Query(ctx, `SELECT cluster_id, dashboard_id, found, checked_at FROM metrics_dashboard_data WHERE cluster_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c uuid.UUID
		var d string
		var f []string
		var at time.Time
		if err := rows.Scan(&c, &d, &f, &at); err != nil {
			return nil, err
		}
		set := map[string]bool{}
		for _, n := range f {
			set[n] = true
		}
		if out[c] == nil {
			out[c] = map[string]foundSet{}
		}
		out[c][d] = foundSet{names: set, at: at}
	}
	return out, rows.Err()
}

// homeClusters asks each usable cluster for its targets and alerts, all at
// once, each within its own limits: one slow cluster says so in its row.
func (a *API) homeClusters(r *http.Request, insts []promread.ClusterInstances) []HomeCluster {
	out := make([]HomeCluster, len(insts))
	var wg sync.WaitGroup
	envs := map[uuid.UUID]string{}
	if rows, err := a.DB.Query(r.Context(), `SELECT id, COALESCE(labels->>'env', '') FROM clusters`); err == nil {
		for rows.Next() {
			var id uuid.UUID
			var env string
			if rows.Scan(&id, &env) == nil {
				envs[id] = env
			}
		}
		rows.Close()
	}
	for i, ci := range insts {
		out[i] = HomeCluster{ClusterID: ci.ClusterID, ClusterName: ci.ClusterName, Env: envs[ci.ClusterID]}
		for j := range ci.Instances {
			if ci.InUse != nil && ci.Instances[j].InstanceID == *ci.InUse {
				inst := ci.Instances[j]
				out[i].Instance = &inst
			}
		}
		if !ci.Usable {
			out[i].Health = "no_prometheus"
			switch {
			case ci.Problem != nil && *ci.Problem == promread.ProblemAgentOffline:
				out[i].Health = "agent_offline"
			case ci.Problem != nil && *ci.Problem == promread.ProblemAgentTooOld:
				out[i].Health = "update_agent"
			}
			if ci.Problem != nil {
				out[i].Reason = promread.UnavailableText(*ci.Problem)
			}
			continue
		}
		wg.Add(1)
		go func(h *HomeCluster) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			scalar := func(expr string) (*int, error) {
				ans, err := a.Reader.Do(ctx, promread.Query{Cluster: h.ClusterID, Principal: principal(r), Endpoint: promread.EPQuery, Expr: expr})
				if err != nil {
					return nil, err
				}
				n := 0
				if len(ans.Series) > 0 && len(ans.Series[0].Values) > 0 {
					n = int(ans.Series[0].Values[0].V)
				}
				return &n, nil
			}
			var err error
			if h.TargetsUp, err = scalar("count(up == 1) or vector(0)"); err == nil {
				h.Targets, err = scalar("count(up) or vector(0)")
			}
			if err == nil && h.Instance != nil {
				v, ret := promread.Describe(ctx, a.Reader, h.ClusterID, principal(r))
				if v != "" {
					h.Instance.Version = v
				}
				if ret != "" {
					h.Instance.Retention = ret
				}
			}
			if err == nil {
				var alerts []Alert
				if alerts, err = a.clusterAlerts(ctx, h.ClusterID, h.ClusterName, principal(r)); err == nil {
					n := len(alerts)
					h.AlertsFiring = &n
				}
			}
			switch {
			case err != nil:
				h.Health = "not_answering"
				if u, ok := promread.AsUnavailable(err); ok {
					h.Reason = promread.UnavailableText(u.Reason)
				}
			case h.Targets != nil && h.TargetsUp != nil && *h.TargetsUp < *h.Targets:
				h.Health = "targets_down"
			default:
				h.Health = "ok"
			}
		}(&out[i])
	}
	wg.Wait()
	return out
}

// Alert is an alert firing in a cluster's Prometheus (read-only).
type Alert struct {
	ClusterID   uuid.UUID         `json:"cluster_id"`
	ClusterName string            `json:"cluster_name"`
	Name        string            `json:"name"`
	Severity    string            `json:"severity"`
	State       string            `json:"state"`
	ActiveAt    *time.Time        `json:"active_at"`
	Labels      map[string]string `json:"labels"`
	Summary     string            `json:"summary"`
}

// keyLabels are the labels shown with an alert.
var keyLabels = []string{"namespace", "pod", "container", "job", "node", "persistentvolumeclaim", "service", "deployment",
	"statefulset", "daemonset", "instance"}

// clusterAlerts reads /api/v1/alerts of a cluster: the firing alerts.
func (a *API) clusterAlerts(ctx context.Context, cluster uuid.UUID, name, who string) ([]Alert, error) {
	ans, err := a.Reader.Do(ctx, promread.Query{Cluster: cluster, Principal: who, Endpoint: promread.EPAlerts})
	if err != nil {
		return nil, err
	}
	var raw struct {
		Alerts []struct {
			Labels      map[string]string `json:"labels"`
			Annotations map[string]string `json:"annotations"`
			State       string            `json:"state"`
			ActiveAt    *time.Time        `json:"activeAt"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(ans.Raw, &raw); err != nil {
		return nil, errors.New("decode alerts")
	}
	out := []Alert{}
	for _, x := range raw.Alerts {
		if x.State != "firing" || x.Labels["alertname"] == "Watchdog" || x.Labels["alertname"] == "InfoInhibitor" {
			continue
		}
		keep := map[string]string{}
		for _, k := range keyLabels {
			if v, ok := x.Labels[k]; ok {
				keep[k] = v
			}
		}
		sum := x.Annotations["summary"]
		if sum == "" {
			sum = x.Annotations["description"]
		}
		if len(sum) > 300 {
			sum = sum[:300]
		}
		out = append(out, Alert{ClusterID: cluster, ClusterName: name, Name: x.Labels["alertname"], Severity: x.Labels["severity"],
			State: x.State, ActiveAt: x.ActiveAt, Labels: keep, Summary: sum})
	}
	return out, nil
}

// severityRank orders critical first.
func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	case "info":
		return 2
	}
	return 3
}

// SortAlerts orders alerts: critical first, then the oldest.
func SortAlerts(alerts []Alert) {
	sort.SliceStable(alerts, func(i, j int) bool {
		a, b := alerts[i], alerts[j]
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) < severityRank(b.Severity)
		}
		if a.ActiveAt != nil && b.ActiveAt != nil && !a.ActiveAt.Equal(*b.ActiveAt) {
			return a.ActiveAt.Before(*b.ActiveAt)
		}
		return a.ClusterName+a.Name < b.ClusterName+b.Name
	})
}

// Unavailable is a cluster whose alerts were not read.
type Unavailable struct {
	ClusterID   uuid.UUID `json:"cluster_id"`
	ClusterName string    `json:"cluster_name"`
	Reason      string    `json:"reason"`
	// Late: it did not answer within FanTimeout, as a war room panel's
	// late cluster.
	Late bool `json:"late,omitempty"`
}

// LateText is the reason of a cluster that did not answer in time.
const LateText = "Prometheus did not answer within 10 s."

// hidesAlerts says whether a cluster has a Prometheus whose alerts Firing
// now would show, were it not for its problem: one is in use, whatever
// keeps it from being read, or the one in use is gone.
func hidesAlerts(ci promread.ClusterInstances) bool {
	return ci.Problem != nil && (ci.InUse != nil || *ci.Problem == promread.ProblemChosenGone)
}

// FiringIn reads the firing alerts of the given clusters at once, each
// within FanTimeout as the war room's panels; a cluster that does not
// answer, or whose Prometheus cannot be read now (hidesAlerts), is listed
// in unavailable, late when it ran out of time.
func (a *API) FiringIn(ctx context.Context, insts []promread.ClusterInstances, who string) ([]Alert, []Unavailable) {
	var mu sync.Mutex
	alerts := []Alert{}
	unavailable := []Unavailable{}
	var wg sync.WaitGroup
	for _, ci := range insts {
		if !ci.Usable {
			// An offline or old agent, no ready pod or an instance that is
			// gone hides alerts that may fire; the other clusters here have
			// no Prometheus that Olympos reads.
			if hidesAlerts(ci) {
				mu.Lock()
				unavailable = append(unavailable, Unavailable{ClusterID: ci.ClusterID, ClusterName: ci.ClusterName,
					Reason: promread.UnavailableText(*ci.Problem)})
				mu.Unlock()
			}
			continue
		}
		wg.Add(1)
		go func(ci promread.ClusterInstances) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, FanTimeout)
			defer cancel()
			got, err := a.clusterAlerts(cctx, ci.ClusterID, ci.ClusterName, who)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				u := Unavailable{ClusterID: ci.ClusterID, ClusterName: ci.ClusterName, Reason: "Prometheus did not answer."}
				switch un, ok := promread.AsUnavailable(err); {
				case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, promread.ErrTimeout):
					u.Reason, u.Late = LateText, true
				case ok:
					u.Reason = promread.UnavailableText(un.Reason)
				}
				unavailable = append(unavailable, u)
				return
			}
			alerts = append(alerts, got...)
		}(ci)
	}
	wg.Wait()
	SortAlerts(alerts)
	return alerts, unavailable
}

func (a *API) alerts(w http.ResponseWriter, r *http.Request) {
	ids, err := httpx.ScopedClusters(r.Context(), a.DB, httpx.Subject(r), authz.PermRead)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if r.URL.Query().Get("cluster") != "" {
		id, ok := a.cluster(w, r)
		if !ok {
			return
		}
		ids = []uuid.UUID{id}
	}
	insts := []promread.ClusterInstances{}
	if len(ids) > 0 {
		if insts, err = a.Instances.Load(r.Context(), a.Agents, ids); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
	}
	alerts, unavailable := a.FiringIn(r.Context(), insts, principal(r))
	httpx.JSON(w, http.StatusOK, map[string]any{"items": alerts, "unavailable": unavailable})
}

// FanClusters are the clusters a tv panel reads, of the given IDs: their
// names, environments and, for one that cannot be read, why.
func (a *API) FanClusters(ctx context.Context, ids []uuid.UUID) ([]FanCluster, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	insts, err := a.Instances.Load(ctx, a.Agents, ids)
	if err != nil {
		return nil, err
	}
	envs := map[uuid.UUID]string{}
	rows, err := a.DB.Query(ctx, `SELECT id, COALESCE(labels->>'env', '') FROM clusters WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id uuid.UUID
		var env string
		if rows.Scan(&id, &env) == nil {
			envs[id] = env
		}
	}
	rows.Close()
	out := make([]FanCluster, 0, len(insts))
	for _, ci := range insts {
		fc := FanCluster{ID: ci.ClusterID, Name: ci.ClusterName, Env: envs[ci.ClusterID]}
		if !ci.Usable {
			fc.Problem = promread.ProblemNoInstance
			if ci.Problem != nil {
				fc.Problem = *ci.Problem
			}
		}
		out = append(out, fc)
	}
	return out, nil
}

// fanPanel reads a tv panel (the war room) on every cluster of the caller's
// scope at once.
func (a *API) fanPanel(w http.ResponseWriter, r *http.Request, d *Dashboard, p *Panel) {
	ids, err := httpx.ScopedClusters(r.Context(), a.DB, httpx.Subject(r), authz.PermRead)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	vals, err := values(d, r.URL.Query())
	if err != nil {
		httpx.FieldErrors(w, "Invalid variables.", map[string]string{"variables": err.Error()})
		return
	}
	from, to, ok := a.timeRange(w, r)
	if !ok {
		return
	}
	clusters, err := a.FanClusters(r.Context(), ids)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, RunFanPanel(r.Context(), a.Reader, PanelRequest{Dashboard: d, Panel: p, Principal: principal(r),
		From: from, To: to, Values: vals}, clusters))
}

// Firing is "Firing now" on the given clusters: the alerts firing in their
// Prometheus merged with Olympos's own, critical first.
func (a *API) Firing(ctx context.Context, ids []uuid.UUID, who string) (map[string]any, error) {
	insts := []promread.ClusterInstances{}
	if len(ids) > 0 {
		var err error
		if insts, err = a.Instances.Load(ctx, a.Agents, ids); err != nil {
			return nil, err
		}
	}
	prom, unavailable := a.FiringIn(ctx, insts, who)
	items, failed := firing.Olympos(ctx, a.DB, ids)
	for _, x := range prom {
		cid, cname := x.ClusterID, x.ClusterName
		since := time.Time{}
		if x.ActiveAt != nil {
			since = *x.ActiveAt
		}
		sev := x.Severity
		if sev != "critical" && sev != "warning" {
			sev = "info"
		}
		items = append(items, firing.Item{Source: "prometheus", Name: x.Name, Severity: sev, ClusterID: &cid, ClusterName: &cname,
			Object: alertObject(x.Labels), Since: since})
	}
	firing.Sort(items)
	if failed == nil {
		failed = []string{}
	}
	return map[string]any{"items": items, "unavailable": unavailable, "sources_failed": failed}, nil
}

// alertObject is what a Prometheus alert is about, from its key labels.
func alertObject(l map[string]string) string {
	switch {
	case l["namespace"] != "" && l["pod"] != "":
		return l["namespace"] + "/" + l["pod"]
	case l["namespace"] != "" && l["persistentvolumeclaim"] != "":
		return l["namespace"] + "/" + l["persistentvolumeclaim"]
	case l["namespace"] != "" && l["job"] != "":
		return l["namespace"] + "/" + l["job"]
	case l["job"] != "":
		return l["job"]
	case l["node"] != "":
		return l["node"]
	}
	return l["namespace"]
}

func (a *API) firing(w http.ResponseWriter, r *http.Request) {
	ids, err := httpx.ScopedClusters(r.Context(), a.DB, httpx.Subject(r), authz.PermRead)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	out, err := a.Firing(r.Context(), ids, principal(r))
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}
