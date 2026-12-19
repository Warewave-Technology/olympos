package clouds

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Finding states as the Security tab shows them.
const (
	StateNew      = "new" // open, first seen in the last 7 days
	StateOpen     = "open"
	StateAccepted = "accepted"
	StateResolved = "resolved"
)

// MaxAcceptance is the longest an acceptance lasts (SPEC §22.6).
const MaxAcceptance = 365 * 24 * time.Hour

// findingState is the state of a finding as the API gives it.
const findingState = `CASE WHEN f.state = 'resolved' THEN 'resolved' WHEN f.accepted_until > now() THEN 'accepted'
	WHEN f.first_seen_at > now() - interval '7 days' THEN 'new' ELSE 'open' END`

// Acceptance is who accepted a finding, why and until when.
type Acceptance struct {
	Reason string    `json:"reason"`
	Until  time.Time `json:"until"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// FindingView is a row of the Security tab.
type FindingView struct {
	ID           uuid.UUID   `json:"id"`
	ResourceID   string      `json:"resource_id"`
	ResourceType string      `json:"resource_type"`
	ResourceName string      `json:"resource_name"`
	RuleID       string      `json:"rule_id"`
	Severity     string      `json:"severity"`
	Title        string      `json:"title"`
	Remediation  string      `json:"remediation"`
	Sources      []string    `json:"sources"`
	Exposed      bool        `json:"exposed"`
	State        string      `json:"state"`
	FirstSeen    time.Time   `json:"first_seen"`
	LastSeen     time.Time   `json:"last_seen"`
	ResolvedAt   *time.Time  `json:"resolved_at,omitempty"`
	Accepted     *Acceptance `json:"accepted,omitempty"`
}

// FindingList is GET …/findings.
type FindingList struct {
	Items     []FindingView `json:"items"`
	Total     int           `json:"total"`
	Page      int           `json:"page"`
	PerPage   int           `json:"per_page"`
	Counts    FindingCounts `json:"counts"`
	CanAccept bool          `json:"can_accept"`
}

// FindingCounts are the unresolved findings of the subscription, for the
// quick filters.
type FindingCounts struct {
	Severities
	Exposed  int `json:"exposed"`
	New      int `json:"new"`
	RBAC     int `json:"rbac"`
	Accepted int `json:"accepted"`
}

// paging reads page and per_page into f's errors.
func paging(qv url.Values, f map[string]string) (page, perPage int) {
	page, perPage = 1, 50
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
	return page, perPage
}

// sqlWhere builds a WHERE clause with numbered arguments.
type sqlWhere struct {
	where string
	args  []any
}

func (w *sqlWhere) add(cond string, v any) {
	w.args = append(w.args, v)
	w.where += " AND " + strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(w.args)))
}

var findingSorts = map[string]string{
	"severity":   "CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END",
	"first_seen": "f.first_seen_at",
	"resource":   "lower(f.resource_name)",
	"title":      "lower(f.title)",
}

const rbacRules = `(f.rule_id LIKE 'azure.rbac.%' OR f.rule_id = 'azure.clouds.identity_can_write')`

func (a *API) listFindings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	x, ok := a.findReadable(w, r)
	if !ok {
		return
	}
	qv := r.URL.Query()
	f := map[string]string{}
	page, perPage := paging(qv, f)
	sortBy := qv.Get("sort")
	if sortBy == "" {
		sortBy = "severity"
	}
	col, ok := findingSorts[sortBy]
	if !ok {
		f["sort"] = "severity, first_seen, resource or title."
	}
	dir := strings.ToLower(qv.Get("dir"))
	if dir == "" {
		dir = "asc"
		if sortBy == "first_seen" {
			dir = "desc"
		}
	}
	if dir != "asc" && dir != "desc" {
		f["dir"] = "asc or desc."
	}
	q := sqlWhere{where: "f.subscription_id = $1", args: []any{x.id}}
	switch st := qv.Get("state"); st {
	case "":
		q.where += " AND f.state = 'open'"
	case StateOpen:
		q.where += " AND f.state = 'open' AND (f.accepted_until IS NULL OR f.accepted_until <= now())"
	case StateNew:
		q.where += " AND f.state = 'open' AND (f.accepted_until IS NULL OR f.accepted_until <= now()) AND f.first_seen_at > now() - interval '7 days'"
	case StateAccepted:
		q.where += " AND f.state = 'open' AND f.accepted_until > now()"
	case StateResolved:
		q.where += " AND f.state = 'resolved'"
	default:
		f["state"] = "new, open, accepted or resolved."
	}
	if v := qv.Get("severity"); v != "" {
		if v != "high" && v != "medium" && v != "low" {
			f["severity"] = "high, medium or low."
		}
		q.add("f.severity = ?", v)
	}
	if v := qv.Get("source"); v != "" {
		if v != "olympos" && v != "defender" && v != "policy" && v != "advisor" {
			f["source"] = "olympos, defender, policy or advisor."
		}
		q.add("? = ANY(f.sources)", v)
	}
	switch qv.Get("quick") {
	case "":
	case "exposed":
		q.where += " AND f.exposed"
	case "rbac":
		q.where += " AND " + rbacRules
	default:
		f["quick"] = "exposed or rbac."
	}
	for k, n := range map[string]int{"q": 200, "type": 200} {
		if len(qv.Get(k)) > n {
			f[k] = "Too long."
		}
	}
	if len(f) > 0 {
		httpx.FieldErrors(w, "Invalid filter or page.", f)
		return
	}
	if v := qv.Get("type"); v != "" {
		q.add("f.resource_type = ?", strings.ToLower(v))
	}
	if v := strings.TrimSpace(qv.Get("q")); v != "" {
		q.add("(strpos(lower(f.resource_name), ?) > 0 OR strpos(lower(f.title), ?) > 0 OR strpos(f.rule_id, ?) > 0 OR strpos(f.resource_id, ?) > 0)", strings.ToLower(v))
	}
	out := FindingList{Items: []FindingView{}, Page: page, PerPage: perPage, CanAccept: httpx.Subject(r).Can(authz.PermCloudFindingAccept, x.labels)}
	if err := a.DB.QueryRow(ctx, `SELECT count(*) FROM cloud_findings f WHERE `+q.where, q.args...).Scan(&out.Total); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if err := a.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT acc AND severity = 'high'), count(*) FILTER (WHERE NOT acc AND severity = 'medium'),
		  count(*) FILTER (WHERE NOT acc AND severity = 'low'), count(*) FILTER (WHERE NOT acc AND exposed),
		  count(*) FILTER (WHERE NOT acc AND first_seen_at > now() - interval '7 days'), count(*) FILTER (WHERE NOT acc AND rbac), count(*) FILTER (WHERE acc)
		FROM (SELECT f.severity, f.exposed, f.first_seen_at, `+rbacRules+` AS rbac, COALESCE(f.accepted_until > now(), false) AS acc
		  FROM cloud_findings f WHERE f.subscription_id = $1 AND f.state = 'open') s`, x.id).
		Scan(&out.Counts.High, &out.Counts.Medium, &out.Counts.Low, &out.Counts.Exposed, &out.Counts.New, &out.Counts.RBAC, &out.Counts.Accepted); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	args := append(q.args, perPage, (page-1)*perPage)
	rows, err := a.DB.Query(ctx, `SELECT f.id, f.resource_id, f.resource_type, f.resource_name, f.rule_id, f.severity, f.title, f.remediation,
		  f.sources, f.exposed, `+findingState+`, f.first_seen_at, f.last_seen_at, f.resolved_at,
		  f.accepted_reason, f.accepted_until, COALESCE(p.upn_snapshot, ''), f.accepted_at
		FROM cloud_findings f LEFT JOIN principals p ON p.id = f.accepted_by
		WHERE `+q.where+` ORDER BY `+col+` `+dir+`, f.first_seen_at DESC, f.id
		LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		v, err := scanFinding(rows)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		out.Items = append(out.Items, v)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

func scanFinding(row pgx.Row) (FindingView, error) {
	var v FindingView
	var reason, by string
	var until, at *time.Time
	if err := row.Scan(&v.ID, &v.ResourceID, &v.ResourceType, &v.ResourceName, &v.RuleID, &v.Severity, &v.Title, &v.Remediation,
		&v.Sources, &v.Exposed, &v.State, &v.FirstSeen, &v.LastSeen, &v.ResolvedAt, &reason, &until, &by, &at); err != nil {
		return v, err
	}
	if until != nil && until.After(time.Now()) && at != nil {
		v.Accepted = &Acceptance{Reason: reason, Until: *until, By: by, At: *at}
	}
	return v, nil
}

// acceptanceInput is PUT …/findings/{findingId}/acceptance.
type acceptanceInput struct {
	Reason string    `json:"reason"`
	Until  time.Time `json:"until"`
}

// acceptable finds an open finding of a subscription the caller may
// accept findings on: 404 when the caller cannot read the subscription or
// there is no such finding, 403 when it can read but not accept.
func (a *API) acceptable(w http.ResponseWriter, r *http.Request) (*sub, uuid.UUID, bool) {
	x, ok := a.findReadable(w, r)
	if !ok {
		return nil, uuid.Nil, false
	}
	fid, err := uuid.Parse(chi.URLParam(r, "findingId"))
	if err != nil {
		httpx.NotFound(w)
		return nil, uuid.Nil, false
	}
	if !httpx.Subject(r).Can(authz.PermCloudFindingAccept, x.labels) {
		httpx.Error(w, http.StatusForbidden, "Accepting a cloud finding needs security-admin on the subscription.")
		return nil, uuid.Nil, false
	}
	return x, fid, true
}

var errNoFinding = errors.New("no open finding")

func (a *API) acceptFinding(w http.ResponseWriter, r *http.Request) {
	x, fid, ok := a.acceptable(w, r)
	if !ok {
		return
	}
	var in acceptanceInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	f := map[string]string{}
	if n := utf8.RuneCountInString(in.Reason); n < 3 || n > 500 {
		f["reason"] = "From 3 to 500 characters."
	}
	now := time.Now()
	if !in.Until.After(now) || in.Until.Sub(now) > MaxAcceptance {
		f["until"] = "A date after now and at most 365 days ahead."
	}
	if len(f) > 0 {
		httpx.FieldErrors(w, "Invalid acceptance.", f)
		return
	}
	ctx := r.Context()
	var v FindingView
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		var rule, res string
		err := tx.QueryRow(ctx, `UPDATE cloud_findings SET accepted_reason = $3, accepted_until = $4, accepted_by = $5, accepted_at = now()
			WHERE id = $1 AND subscription_id = $2 AND state = 'open' RETURNING rule_id, resource_id`,
			fid, x.id, in.Reason, in.Until, httpx.ActorID(r)).Scan(&rule, &res)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoFinding
		}
		if err != nil {
			return err
		}
		if err := httpx.Record(r, tx, "cloud.finding.accepted", "cloud_finding", fid.String(), nil, map[string]any{
			"subscription_id": x.SubscriptionID, "rule_id": rule, "resource_id": res, "reason": in.Reason, "until": in.Until}); err != nil {
			return err
		}
		v, err = a.finding(r, tx, fid)
		return err
	})
	a.respondFinding(w, r, v, err)
}

func (a *API) unacceptFinding(w http.ResponseWriter, r *http.Request) {
	x, fid, ok := a.acceptable(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var v FindingView
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		var rule, res string
		err := tx.QueryRow(ctx, `UPDATE cloud_findings SET accepted_reason = '', accepted_until = NULL, accepted_by = NULL, accepted_at = NULL
			WHERE id = $1 AND subscription_id = $2 AND accepted_until IS NOT NULL RETURNING rule_id, resource_id`, fid, x.id).Scan(&rule, &res)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoFinding
		}
		if err != nil {
			return err
		}
		if err := httpx.Record(r, tx, "cloud.finding.acceptance_removed", "cloud_finding", fid.String(), nil, map[string]any{
			"subscription_id": x.SubscriptionID, "rule_id": rule, "resource_id": res}); err != nil {
			return err
		}
		v, err = a.finding(r, tx, fid)
		return err
	})
	a.respondFinding(w, r, v, err)
}

func (a *API) finding(r *http.Request, q store.Querier, fid uuid.UUID) (FindingView, error) {
	return scanFinding(q.QueryRow(r.Context(), `SELECT f.id, f.resource_id, f.resource_type, f.resource_name, f.rule_id, f.severity, f.title,
		  f.remediation, f.sources, f.exposed, `+findingState+`, f.first_seen_at, f.last_seen_at, f.resolved_at,
		  f.accepted_reason, f.accepted_until, COALESCE(p.upn_snapshot, ''), f.accepted_at
		FROM cloud_findings f LEFT JOIN principals p ON p.id = f.accepted_by WHERE f.id = $1`, fid))
}

func (a *API) respondFinding(w http.ResponseWriter, r *http.Request, v FindingView, err error) {
	switch {
	case errors.Is(err, errNoFinding):
		httpx.NotFound(w)
	case err != nil:
		httpx.Internal(w, r, a.Log, err)
	default:
		httpx.JSON(w, http.StatusOK, v)
	}
}

// ChangeView is a row of the Changes tab. Caller is shown here only and
// never sent in an event.
type ChangeView struct {
	ID           uuid.UUID `json:"id"`
	Source       string    `json:"source"`
	At           time.Time `json:"at"`
	Kind         string    `json:"kind"`
	Operation    string    `json:"operation"`
	ResourceID   string    `json:"resource_id"`
	ResourceType string    `json:"resource_type"`
	ResourceName string    `json:"resource_name"`
	Caller       string    `json:"caller"`
	Detail       string    `json:"detail,omitempty"`
}

var changeKinds = map[string]bool{ChangeNSGRule: true, ChangeRoleAssignment: true, ChangePublicAccess: true, ChangeKeyVaultAccess: true,
	ChangeLockDeleted: true, ChangeDiagnostic: true}

func (a *API) listChanges(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	x, ok := a.findReadable(w, r)
	if !ok {
		return
	}
	qv := r.URL.Query()
	f := map[string]string{}
	page, perPage := paging(qv, f)
	q := sqlWhere{where: "subscription_id = $1", args: []any{x.id}}
	if v := qv.Get("kind"); v != "" {
		if !changeKinds[v] {
			f["kind"] = "nsg_rule, role_assignment, public_access, key_vault_access, lock_deleted or diagnostic_deleted."
		}
		q.add("kind = ?", v)
	}
	if v := qv.Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 90 {
			f["days"] = "From 1 to 90."
		}
		q.add("at > now() - make_interval(days => ?)", n)
	}
	if len(qv.Get("q")) > 200 {
		f["q"] = "Too long."
	}
	if len(f) > 0 {
		httpx.FieldErrors(w, "Invalid filter or page.", f)
		return
	}
	if v := strings.TrimSpace(qv.Get("q")); v != "" {
		q.add("(strpos(lower(resource_name), ?) > 0 OR strpos(resource_id, ?) > 0 OR strpos(lower(caller), ?) > 0)", strings.ToLower(v))
	}
	var total int
	if err := a.DB.QueryRow(ctx, `SELECT count(*) FROM cloud_changes WHERE `+q.where, q.args...).Scan(&total); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	args := append(q.args, perPage, (page-1)*perPage)
	rows, err := a.DB.Query(ctx, `SELECT id, source, at, kind, operation, resource_id, resource_type, resource_name, caller, detail
		FROM cloud_changes WHERE `+q.where+` ORDER BY at DESC, id LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	items := []ChangeView{}
	for rows.Next() {
		var v ChangeView
		if err := rows.Scan(&v.ID, &v.Source, &v.At, &v.Kind, &v.Operation, &v.ResourceID, &v.ResourceType, &v.ResourceName, &v.Caller, &v.Detail); err != nil {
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
