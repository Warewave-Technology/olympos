package clouds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
	"github.com/Warewave-Technology/olympos/internal/environment"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Posture limits (SPEC §22.6).
const (
	// MaxFindings bounds the findings one subscription's run keeps. A run
	// that reaches it stores the first ones and resolves nothing.
	MaxFindings = 20000
	// MaxEventsPerRun bounds the events one run of a subscription sends;
	// the Security and Changes tabs list the rest.
	MaxEventsPerRun = 20
	// PostureTimeout bounds one subscription's posture run.
	PostureTimeout = 10 * time.Minute
)

// Source states of a posture run (cloud_subscriptions.posture_sources).
const (
	SourceOK        = "ok"
	SourceForbidden = "forbidden" // the identity's roles do not allow the read
	SourceFailed    = "failed"
	SourcePartial   = "partial" // cut at a limit
)

// sourceRank orders the states of one source's reads: the worst wins.
var sourceRank = map[string]int{"": 0, SourceOK: 1, SourceForbidden: 2, SourcePartial: 3, SourceFailed: 4}

// complete reports whether a source's findings of this run are the whole
// truth: what it no longer reports is resolved. A forbidden source is
// switched off, so its findings are resolved too.
func complete(state string) bool { return state == SourceOK || state == SourceForbidden }

// Posture reads the posture of each monitored subscription.
type Posture struct {
	*Service
}

// Run is the leader loop.
func (p *Posture) Run(ctx context.Context) {
	schedule.RunLeader(ctx, p.DB, schedule.LockCloudsPosture, tick, p.Log, p.Tick)
}

// dueSubscriptions lists the monitored subscriptions whose column at is
// older than every, the longest due first.
func dueSubscriptions(ctx context.Context, q store.Querier, connID uuid.UUID, at string, every time.Duration) ([]due, error) {
	rows, err := q.Query(ctx, `SELECT id, subscription_id FROM cloud_subscriptions
		WHERE connection_id = $1 AND monitored AND gone_at IS NULL
		  AND (`+at+` IS NULL OR `+at+` < now() - make_interval(secs => $2))
		ORDER BY `+at+` NULLS FIRST`, connID, every.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.sub); err != nil {
			return nil, err
		}
		list = append(list, d)
	}
	return list, rows.Err()
}

// parallel runs fn for each due subscription, at most Parallel at once, and
// waits for them.
func parallel(ctx context.Context, list []due, fn func(due)) error {
	sem := make(chan struct{}, Parallel)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, d := range list {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		wg.Add(1)
		go func(d due) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(d)
		}(d)
	}
	return nil
}

// Tick reads the subscriptions that are due.
func (p *Posture) Tick(ctx context.Context) error {
	conn, err := LoadConnection(ctx, p.DB)
	if err == ErrNotConnected {
		return nil
	}
	if err != nil {
		return err
	}
	if conn.ObjectID == "" {
		return nil
	}
	set := p.Settings.Get(ctx)
	list, err := dueSubscriptions(ctx, p.DB, conn.ID, "posture_at", set.PostureInterval)
	if err != nil {
		return err
	}
	return parallel(ctx, list, func(d due) {
		if err := p.Collect(ctx, conn, d.id, d.sub, set.MaxResources); err != nil {
			p.Log.Warn("clouds posture", "subscription", d.sub, "err", err)
		}
	})
}

// postureRun is what one run read.
type postureRun struct {
	findings  []azure.Finding
	sources   map[string]string
	errs      []string
	truncated bool
	score     *[2]float64
	plans     map[string]string
}

func (r *postureRun) note(source string, err error) {
	state := SourceOK
	switch {
	case err == nil:
	case arm.Forbidden(err):
		state = SourceForbidden
	default:
		state = SourceFailed
		r.errs = append(r.errs, source+": "+trimErr(err))
	}
	if sourceRank[state] > sourceRank[r.sources[source]] {
		r.sources[source] = state
	}
}

func (r *postureRun) cut(source string, truncated bool) {
	if truncated {
		r.truncated = true
		if sourceRank[SourcePartial] > sourceRank[r.sources[source]] {
			r.sources[source] = SourcePartial
		}
	}
}

var errTooMany = errors.New("more findings than the limit")

// Collect runs one posture read of a subscription and stores it.
func (p *Posture) Collect(ctx context.Context, conn Connection, id uuid.UUID, subID string, max int) (err error) {
	ctx, cancel := context.WithTimeout(ctx, PostureTimeout)
	defer cancel()
	run := &postureRun{sources: map[string]string{}}
	var sub postureSub
	defer func() {
		if rec := recover(); rec != nil {
			p.Log.Error("clouds posture panic", "subscription", subID, "panic", rec, "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", rec)
		}
		if err != nil {
			for _, s := range []string{azure.SourceOlympos, azure.SourceDefender, azure.SourcePolicy, azure.SourceAdvisor} {
				run.sources[s] = SourceFailed
			}
			run.errs = append(run.errs, trimErr(err))
			run.findings = nil
		}
		if serr := p.store(context.WithoutCancel(ctx), id, subID, sub, run); serr != nil && err == nil {
			err = serr
		}
	}()
	if sub, err = loadPostureSub(ctx, p.DB, id); err != nil {
		return err
	}
	cl, err := p.client(ctx, conn)
	if err != nil {
		return err
	}
	r := &azure.Reader{C: cl}
	env := azure.Env{SubscriptionID: subID, Prod: sub.prod, Now: time.Now().UTC()}

	// Olympos rules: the posture query, role assignments, the inventory's
	// AKS clusters and the self-check.
	var ol []azure.Finding
	t, err := r.PostureResources(ctx, subID, max, func(res azure.PostureResource) error {
		fs, err := azure.EvaluateResource(env, res)
		if err != nil {
			return err
		}
		ol = append(ol, fs...)
		if len(ol) > MaxFindings {
			return errTooMany
		}
		return nil
	})
	if errors.Is(err, errTooMany) {
		t, err = true, nil
	}
	run.note(azure.SourceOlympos, err)
	run.cut(azure.SourceOlympos, t)
	as, roles, t, err := r.Authorization(ctx, subID, max)
	run.note(azure.SourceOlympos, err)
	run.cut(azure.SourceOlympos, t)
	ol = append(ol, azure.EvaluateAuthorization(env, as, roles)...)
	clusters, err := loadAKS(ctx, p.DB, id, subID)
	run.note(azure.SourceOlympos, err)
	for _, c := range clusters {
		ol = append(ol, azure.EvaluateAKS(c)...)
	}
	if len(sub.writeRoles) > 0 {
		ol = append(ol, azure.IdentityCanWrite(subID, sub.writeRoles))
	}

	// Defender for Cloud.
	ass, t, err := r.Assessments(ctx, subID, MaxFindings)
	run.note(azure.SourceDefender, err)
	run.cut(azure.SourceDefender, t)
	if cur, mx, ok, err := r.SecureScore(ctx, subID); err == nil && ok {
		run.score = &[2]float64{cur, mx}
	} else {
		run.note(azure.SourceDefender, err)
	}
	plans, err := r.Pricings(ctx, subID)
	run.note(azure.SourceDefender, err)
	run.plans = plans

	// Azure Policy and Advisor.
	ps, t, err := r.PolicyStates(ctx, subID, MaxFindings)
	run.note(azure.SourcePolicy, err)
	run.cut(azure.SourcePolicy, t)
	ad, t, err := r.Advices(ctx, subID, MaxFindings)
	run.note(azure.SourceAdvisor, err)
	run.cut(azure.SourceAdvisor, t)

	names, err := resourceNames(ctx, p.DB, id, ass, ps, ad)
	if err != nil {
		return err
	}
	run.findings = azure.Merge(ol, ass, ps, ad, func(rid string) (string, string) { n := names[rid]; return n[0], n[1] })
	if len(run.findings) > MaxFindings {
		run.findings = run.findings[:MaxFindings]
		run.truncated = true
		for s, st := range run.sources {
			if complete(st) {
				run.sources[s] = SourcePartial
			}
		}
	}
	return nil
}

// endAcceptance clears a finding's acceptance.
const endAcceptance = `accepted_reason = '', accepted_until = NULL, accepted_by = NULL, accepted_at = NULL`

// postureSub is what a run needs to know of the subscription.
type postureSub struct {
	name       string
	prod       bool
	baseline   bool // no posture run yet: send no events
	writeRoles []string
}

func loadPostureSub(ctx context.Context, q store.Querier, id uuid.UUID) (postureSub, error) {
	var s postureSub
	var subID string
	var tags map[string]string
	var wr []azure.WriteRole
	var at *time.Time
	if err := q.QueryRow(ctx, `SELECT subscription_id, name, tags, write_roles, posture_at FROM cloud_subscriptions WHERE id = $1`, id).
		Scan(&subID, &s.name, &tags, &wr, &at); err != nil {
		return s, err
	}
	s.prod = environment.Classify(authz.SubscriptionLabels(subID, tags)).TreatedAsProduction
	s.baseline = at == nil
	seen := map[string]bool{}
	for _, w := range wr {
		if !seen[w.Role] {
			seen[w.Role] = true
			s.writeRoles = append(s.writeRoles, w.Role)
		}
	}
	return s, nil
}

// loadAKS reads the subscription's AKS clusters from the inventory, with
// whether each is in Olympos.
func loadAKS(ctx context.Context, q store.Querier, id uuid.UUID, subID string) ([]azure.AKSCluster, error) {
	groups, err := nodeGroups(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT resource_id, name, props FROM cloud_resources
		WHERE subscription_id = $1 AND type = $2 AND deleted_at IS NULL AND props IS NOT NULL`, id, azure.AKSType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []azure.AKSCluster
	for rows.Next() {
		var c azure.AKSCluster
		if err := rows.Scan(&c.ID, &c.Name, &c.AKS); err != nil {
			return nil, err
		}
		_, c.InOlympos = groups[subID+"|"+strings.ToLower(c.AKS.NodeResourceGroup)]
		c.InOlympos = c.InOlympos && c.AKS.NodeResourceGroup != ""
		out = append(out, c)
	}
	return out, rows.Err()
}

// resourceNames reads, from the inventory, the type and name of the
// resources only a source reported.
func resourceNames(ctx context.Context, q store.Querier, id uuid.UUID, ass []azure.Assessment, ps []azure.PolicyState, ad []azure.Advice) (map[string][2]string, error) {
	var ids []string
	for _, a := range ass {
		ids = append(ids, a.ResourceID)
	}
	for _, s := range ps {
		ids = append(ids, s.ResourceID)
	}
	for _, a := range ad {
		ids = append(ids, a.ResourceID)
	}
	out := map[string][2]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.Query(ctx, `SELECT resource_id, type, name FROM cloud_resources WHERE subscription_id = $1 AND resource_id = ANY($2)`, id, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var rid, typ, name string
		if err := rows.Scan(&rid, &typ, &name); err != nil {
			return nil, err
		}
		out[rid] = [2]string{typ, name}
	}
	return out, rows.Err()
}

type storedFinding struct {
	id       uuid.UUID
	state    string
	sources  []string
	accepted bool // an acceptance that has not ended
	resource string
	rule     string
}

func keep(sources []string, run *postureRun) []string {
	var out []string
	for _, s := range sources {
		if !complete(run.sources[s]) {
			out = append(out, s)
		}
	}
	return out
}

func union(a, b []string) []string {
	m := map[string]bool{}
	for _, s := range append(append([]string{}, a...), b...) {
		m[s] = true
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func sameSet(a, b []string) bool {
	return strings.Join(union(a, nil), ",") == strings.Join(union(b, nil), ",")
}

// store writes a run's findings, resolves what complete sources no longer
// report, records the run on the subscription and sends the events of new
// findings (not on the first run, which is the baseline).
func (p *Posture) store(ctx context.Context, id uuid.UUID, subID string, sub postureSub, run *postureRun) error {
	status := SourceOK
	failed := 0
	for _, s := range []string{azure.SourceOlympos, azure.SourceDefender, azure.SourcePolicy, azure.SourceAdvisor} {
		switch run.sources[s] {
		case SourceFailed:
			failed++
			status = "partial"
		case SourcePartial:
			status = "partial"
		}
	}
	if failed == 4 {
		status = "failed"
	}
	srcJSON, _ := json.Marshal(run.sources)
	msg := strings.Join(run.errs, "; ")
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	return store.Tx(ctx, p.DB, func(tx pgx.Tx) error {
		existing := map[[2]string]storedFinding{}
		rows, err := tx.Query(ctx, `SELECT id, resource_id, rule_id, state, sources, COALESCE(accepted_until > now(), false)
			FROM cloud_findings WHERE subscription_id = $1`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var f storedFinding
			if err := rows.Scan(&f.id, &f.resource, &f.rule, &f.state, &f.sources, &f.accepted); err != nil {
				rows.Close()
				return err
			}
			existing[[2]string{f.resource, f.rule}] = f
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		type opened struct {
			id uuid.UUID
			f  azure.Finding
		}
		var news []opened
		var ended []storedFinding // acceptances that end with this run
		batch := &pgx.Batch{}
		seen := map[[2]string]bool{}
		for _, f := range run.findings {
			k := [2]string{f.ResourceID, f.RuleID}
			seen[k] = true
			ex, ok := existing[k]
			switch {
			case !ok:
				nid := uuid.New()
				batch.Queue(`INSERT INTO cloud_findings (id, subscription_id, resource_id, resource_type, resource_name, rule_id, severity, title,
					remediation, sources, exposed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
					nid, id, f.ResourceID, f.ResourceType, f.ResourceName, f.RuleID, f.Severity, f.Title, f.Remediation, f.Sources, f.Exposed)
				news = append(news, opened{nid, f})
			case ex.state == "resolved":
				// A finding that comes back is new: an acceptance left from
				// before it resolved (one resolved before acceptances ended
				// with the finding) does not cover it.
				batch.Queue(`UPDATE cloud_findings SET state = 'open', resolved_at = NULL, first_seen_at = now(), last_seen_at = now(),
					resource_type = $2, resource_name = $3, severity = $4, title = $5, remediation = $6, sources = $7, exposed = $8,
					`+endAcceptance+` WHERE id = $1`,
					ex.id, f.ResourceType, f.ResourceName, f.Severity, f.Title, f.Remediation, f.Sources, f.Exposed)
				news = append(news, opened{ex.id, f})
				if ex.accepted {
					ended = append(ended, ex)
				}
			default:
				batch.Queue(`UPDATE cloud_findings SET last_seen_at = now(), resource_type = $2, resource_name = $3, severity = $4, title = $5,
					remediation = $6, sources = $7, exposed = $8 WHERE id = $1`,
					ex.id, f.ResourceType, f.ResourceName, f.Severity, f.Title, f.Remediation, union(f.Sources, keep(ex.sources, run)), f.Exposed)
			}
		}
		for k, ex := range existing {
			if seen[k] || ex.state != "open" {
				continue
			}
			left := keep(ex.sources, run)
			switch {
			case len(left) == 0:
				// An acceptance is for the finding it was given for: it ends
				// when the finding resolves.
				batch.Queue(`UPDATE cloud_findings SET state = 'resolved', resolved_at = now(), `+endAcceptance+` WHERE id = $1`, ex.id)
				if ex.accepted {
					ended = append(ended, ex)
				}
			case !sameSet(left, ex.sources):
				batch.Queue(`UPDATE cloud_findings SET sources = $2 WHERE id = $1`, ex.id, left)
			}
		}
		if batch.Len() > 0 {
			if err := tx.SendBatch(ctx, batch).Close(); err != nil {
				return err
			}
		}
		for _, ex := range ended {
			if err := activity.Record(ctx, tx, activity.Entry{ActorKind: "system", Action: "cloud.finding.acceptance_removed",
				ObjectType: "cloud_finding", ObjectID: ex.id.String(), Details: map[string]any{
					"subscription_id": subID, "rule_id": ex.rule, "resource_id": ex.resource, "why": "The finding resolved."}}); err != nil {
				return err
			}
		}

		// The subscription: Defender's score and plans only from a run
		// that read them (cleared when Defender is not readable).
		def := run.sources[azure.SourceDefender]
		var score, scoreMax *float64
		if run.score != nil {
			score, scoreMax = &run.score[0], &run.score[1]
		}
		var plans []byte
		if run.plans != nil {
			plans, _ = json.Marshal(run.plans)
		}
		var failures int
		if err := tx.QueryRow(ctx, `UPDATE cloud_subscriptions SET posture_at = now(), posture_status = $2, posture_error = $3, posture_sources = $4,
			posture_failures = CASE WHEN $2 = 'failed' THEN posture_failures + 1 ELSE 0 END,
			secure_score = CASE WHEN $5 THEN $6 ELSE secure_score END, secure_score_max = CASE WHEN $5 THEN $7 ELSE secure_score_max END,
			defender_plans = CASE WHEN $5 THEN $8::jsonb ELSE defender_plans END
			WHERE id = $1 RETURNING posture_failures`,
			id, status, msg, srcJSON, def == SourceOK || def == SourceForbidden, score, scoreMax, plans).Scan(&failures); err != nil {
			return err
		}
		if status == "failed" && failures == FailuresToAlert {
			if err := notify.Emit(ctx, tx, notify.Event{
				Type:   notify.CloudCollectionFailed,
				Key:    fmt.Sprintf("%s:posture:%s:%d", notify.CloudCollectionFailed, id, time.Now().Unix()),
				Title:  fmt.Sprintf("Posture failed %d times in a row · %s", failures, sub.name),
				Link:   "/clouds/azure/" + subID,
				Fields: map[string]string{"Subscription": sub.name, "ID": subID},
			}); err != nil {
				return err
			}
		}
		if sub.baseline {
			return nil
		}
		sent := 0
		for i, n := range news {
			if sent == MaxEventsPerRun {
				p.Log.Info("clouds posture: more new findings than events", "subscription", subID, "new", len(news), "sent", sent)
				break
			}
			e, ok := findingEvent(n.f, sub.name, subID)
			if !ok {
				continue
			}
			e.Key = fmt.Sprintf("%s:%s:%d", e.Type, n.id, time.Now().Unix())
			e.Seq = i
			if err := notify.Emit(ctx, tx, e); err != nil {
				return err
			}
			sent++
		}
		return nil
	})
}

// findingEvent is the event of a new finding, if it sends one: an AKS
// cluster not in Olympos, else a new exposure, else a new high finding.
// The message names the resource and the finding, never a caller.
func findingEvent(f azure.Finding, subName, subID string) (notify.Event, bool) {
	e := notify.Event{
		Link:   "/clouds/azure/" + subID + "?tab=security",
		Fields: map[string]string{"Subscription": subName, "Resource": f.ResourceName, "Severity": f.Severity, "Sources": strings.Join(f.Sources, ", ")},
	}
	switch {
	case f.RuleID == azure.RuleAKSNotInOlympos:
		e.Type = notify.CloudAKSUnmanaged
		e.Title = "AKS cluster not in Olympos · " + f.ResourceName + " · " + subName
	case f.Exposed:
		e.Type = notify.CloudExposureNew
		e.Title = "Exposed to the internet · " + f.Title + " · " + f.ResourceName
	case f.Severity == azure.SeverityHigh:
		e.Type = notify.CloudFindingNew
		e.Title = "High cloud finding · " + f.Title + " · " + f.ResourceName
	default:
		return e, false
	}
	return e, true
}
