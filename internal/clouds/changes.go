package clouds

import (
	"context"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Risky changes (SPEC §22.6).
const (
	// ChangesOverlap is read again at each run: Activity Log events can
	// arrive late.
	ChangesOverlap = 30 * time.Minute
	// ChangesFirstWindow is how far back the first run reads.
	ChangesFirstWindow = 24 * time.Hour
	// ChangesMaxWindow bounds a run's window after a long outage.
	ChangesMaxWindow = 7 * 24 * time.Hour
	// MaxChangeEvents bounds the Activity Log events one pass reads, and
	// the resource changes one run reads.
	MaxChangeEvents = 20000
	// MaxChangePasses bounds the passes over the Activity Log in one run:
	// a pass that stops at MaxChangeEvents is followed by one over the
	// part of the window it did not reach.
	MaxChangePasses = 5
	ChangesTimeout  = 10 * time.Minute
)

// Kinds of risky changes.
const (
	ChangeNSGRule        = "nsg_rule"
	ChangeRoleAssignment = "role_assignment"
	ChangePublicAccess   = "public_access"
	ChangeKeyVaultAccess = "key_vault_access"
	ChangeLockDeleted    = "lock_deleted"
	ChangeDiagnostic     = "diagnostic_deleted"
)

// riskyOperations are the Activity Log operations that are risky changes,
// with their kind and how they read.
var riskyOperations = map[string][2]string{
	"microsoft.network/networksecuritygroups/securityrules/write":  {ChangeNSGRule, "NSG rule created or changed"},
	"microsoft.network/networksecuritygroups/securityrules/delete": {ChangeNSGRule, "NSG rule deleted"},
	"microsoft.network/networksecuritygroups/write":                {ChangeNSGRule, "NSG created or changed"},
	"microsoft.authorization/roleassignments/write":                {ChangeRoleAssignment, "Role assignment created"},
	"microsoft.authorization/roleassignments/delete":               {ChangeRoleAssignment, "Role assignment deleted"},
	"microsoft.authorization/locks/delete":                         {ChangeLockDeleted, "Resource lock deleted"},
	"microsoft.insights/diagnosticsettings/delete":                 {ChangeDiagnostic, "Diagnostic setting deleted"},
	"microsoft.keyvault/vaults/accesspolicies/write":               {ChangeKeyVaultAccess, "Key Vault access policies changed"},
}

// RiskyChange is a change as it is stored.
type RiskyChange struct {
	Source       string
	EventID      string
	At           time.Time
	Kind         string
	Operation    string
	ResourceID   string
	ResourceType string
	ResourceName string
	Caller       string
	Detail       string
}

// FromActivity turns an Activity Log event into a risky change: only a
// succeeded operation of the list is one.
func FromActivity(e azure.ActivityEvent) (RiskyChange, bool) {
	op, ok := riskyOperations[e.Operation]
	if !ok || !strings.EqualFold(e.Status, "Succeeded") || e.ID == "" {
		return RiskyChange{}, false
	}
	return RiskyChange{Source: "activity_log", EventID: e.ID, At: e.At, Kind: op[0], Operation: op[1], ResourceID: e.ResourceID,
		ResourceType: e.ResourceType, ResourceName: name(e.ResourceID), Caller: e.Caller}, true
}

// FromResourceChange turns a resource change that opened public access
// into a risky change.
func FromResourceChange(c azure.PublicAccessChange) RiskyChange {
	var what []string
	if strings.EqualFold(c.PublicNetworkAccess, "Enabled") {
		what = append(what, "public network access enabled")
	}
	if strings.EqualFold(c.AllowBlobPublicAccess, "true") {
		what = append(what, "anonymous blob access allowed")
	}
	if strings.EqualFold(c.DefaultAction, "Allow") {
		what = append(what, "firewall default action set to Allow")
	}
	return RiskyChange{Source: "resource_changes", EventID: c.ID, At: c.At, Kind: ChangePublicAccess, Operation: "Public access opened",
		ResourceID: c.ResourceID, ResourceType: c.ResourceType, ResourceName: name(c.ResourceID), Caller: c.ChangedBy, Detail: strings.Join(what, ", ")}
}

func name(id string) string {
	if i := strings.LastIndex(id, "/"); i >= 0 {
		return id[i+1:]
	}
	return id
}

// Changes reads the risky changes of each monitored subscription.
type Changes struct {
	*Service
	// maxEvents replaces MaxChangeEvents in tests.
	maxEvents int
}

func (c *Changes) max() int {
	if c.maxEvents > 0 {
		return c.maxEvents
	}
	return MaxChangeEvents
}

// Run is the leader loop.
func (c *Changes) Run(ctx context.Context) {
	schedule.RunLeader(ctx, c.DB, schedule.LockCloudsChanges, tick, c.Log, c.Tick)
}

// Tick reads the subscriptions that are due.
func (c *Changes) Tick(ctx context.Context) error {
	conn, err := LoadConnection(ctx, c.DB)
	if err == ErrNotConnected {
		return nil
	}
	if err != nil {
		return err
	}
	if conn.ObjectID == "" {
		return nil
	}
	set := c.Settings.Get(ctx)
	list, err := dueSubscriptions(ctx, c.DB, conn.ID, "changes_at", set.ChangesInterval)
	if err != nil {
		return err
	}
	return parallel(ctx, list, func(d due) {
		if err := c.Collect(ctx, conn, d.id, d.sub, time.Now().UTC()); err != nil {
			c.Log.Warn("clouds risky changes", "subscription", d.sub, "err", err)
		}
	})
}

// Collect reads one subscription's risky changes up to now and stores them.
func (c *Changes) Collect(ctx context.Context, conn Connection, id uuid.UUID, subID string, now time.Time) (err error) {
	ctx, cancel := context.WithTimeout(ctx, ChangesTimeout)
	defer cancel()
	var until *time.Time
	var subName string
	if err := c.DB.QueryRow(ctx, `SELECT changes_until, name FROM cloud_subscriptions WHERE id = $1`, id).Scan(&until, &subName); err != nil {
		return err
	}
	baseline := until == nil
	from := now.Add(-ChangesFirstWindow)
	if until != nil {
		from = until.Add(-ChangesOverlap)
		if now.Sub(from) > ChangesMaxWindow {
			from = now.Add(-ChangesMaxWindow)
		}
	}
	var found []RiskyChange
	status, msg := "ok", ""
	watermark := now
	defer func() {
		if rec := recover(); rec != nil {
			c.Log.Error("clouds risky changes panic", "subscription", subID, "panic", rec, "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", rec)
		}
		if err != nil {
			status, msg = "failed", trimErr(err)
		}
		if serr := c.store(context.WithoutCancel(ctx), id, subID, subName, watermark, baseline, status, msg, found); serr != nil && err == nil {
			err = serr
		}
	}()
	cl, err := c.client(ctx, conn)
	if err != nil {
		return err
	}
	r := &azure.Reader{C: cl}
	readLog := func(ctx context.Context, from, to time.Time, max int, each func(azure.ActivityEvent) error) (bool, error) {
		return r.ActivityLog(ctx, subID, from, to, max, each)
	}
	activityUntil, gapEnd, complete, err := readActivity(ctx, readLog, from, now, c.max(), MaxChangePasses, func(e azure.ActivityEvent) {
		if ch, ok := FromActivity(e); ok {
			found = append(found, ch)
		}
	})
	if err != nil {
		return err
	}
	pa, t2, err := r.PublicAccessChanges(ctx, subID, from, now, c.max())
	if err != nil {
		return err
	}
	resourceUntil := now
	if t2 {
		// Resource Graph returns them oldest first: read up to the last.
		resourceUntil = from
		if len(pa) > 0 {
			resourceUntil = pa[len(pa)-1].At
		}
	}
	for _, x := range pa {
		found = append(found, FromResourceChange(x))
	}
	watermark = changesWatermark(until, activityUntil, resourceUntil)
	if !complete || t2 {
		var gaps []string
		if !complete {
			gaps = append(gaps, "the Activity Log from "+utcMinute(activityUntil)+" to "+utcMinute(gapEnd))
		}
		if t2 {
			gaps = append(gaps, "resource changes from "+utcMinute(resourceUntil)+" to "+utcMinute(now))
		}
		status, msg = "partial", "More changes than one run reads: not read yet: "+strings.Join(gaps, "; ")+". The next run reads on from "+
			utcMinute(watermark.Add(-ChangesOverlap))+"."
	}
	return nil
}

func utcMinute(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// activityLog reads the Activity Log from..to, at most max events
// (azure.Reader.ActivityLog).
type activityLog func(ctx context.Context, from, to time.Time, max int, each func(azure.ActivityEvent) error) (truncated bool, err error)

// readActivity reads the Activity Log from..to in passes of at most max
// events each, at most passes passes. It returns the part it did not
// read, [lo, hi]: every event from `from` to lo and from hi to `to` was
// read. When it read them all, complete is true and lo and hi are to.
//
// Azure does not document the order of the events. They come in time
// order, oldest or newest first, so a pass that stops at max has read
// either up to its last event (oldest first: the next pass reads from
// there) or down to it (newest first: the next pass reads up to there).
// A pass with no order to go by (every event at one instant), or that
// does not get past where the last one stopped, ends the run. Events on
// the boundary of two passes are read twice; the store keeps each once.
func readActivity(ctx context.Context, read activityLog, from, to time.Time, max, passes int, each func(azure.ActivityEvent)) (lo, hi time.Time, complete bool, err error) {
	lo, hi = from, to
	for i := 0; i < passes; i++ {
		var first, last time.Time
		n := 0
		truncated, err := read(ctx, lo, hi, max, func(e azure.ActivityEvent) error {
			if n == 0 {
				first = e.At
			}
			last = e.At
			n++
			each(e)
			return nil
		})
		if err != nil {
			return from, to, false, err
		}
		if !truncated {
			return to, to, true, nil
		}
		switch {
		case first.Before(last) && last.After(lo): // oldest first
			lo = last
		case last.Before(first) && last.Before(hi): // newest first
			hi = last
		default:
			return lo, hi, false, nil
		}
	}
	return lo, hi, false, nil
}

// changesWatermark is the end of the window a run stores: its end when it
// read every change; else how far it read every change from its start (the
// earlier of the Activity Log's and the resource changes'), and never
// earlier than the last watermark, up to which earlier runs read.
func changesWatermark(last *time.Time, activity, resource time.Time) time.Time {
	w := activity
	if resource.Before(w) {
		w = resource
	}
	if last != nil && last.After(w) {
		return *last
	}
	return w
}

// store writes a run's changes (each once), moves the window on to
// watermark unless the run failed, and sends cloud.risky_change for new
// ones (not on the first run, which is the baseline). The event never
// names the caller.
func (c *Changes) store(ctx context.Context, id uuid.UUID, subID, subName string, watermark time.Time, baseline bool, status, msg string, found []RiskyChange) error {
	return store.Tx(ctx, c.DB, func(tx pgx.Tx) error {
		var news []RiskyChange
		for _, ch := range found {
			tag, err := tx.Exec(ctx, `INSERT INTO cloud_changes (subscription_id, source, event_id, at, kind, operation, resource_id, resource_type,
				resource_name, caller, detail) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
				ON CONFLICT (subscription_id, source, event_id) DO NOTHING`,
				id, ch.Source, ch.EventID, ch.At, ch.Kind, ch.Operation, ch.ResourceID, ch.ResourceType, ch.ResourceName, ch.Caller, ch.Detail)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				news = append(news, ch)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE cloud_subscriptions SET changes_at = now(), changes_status = $2, changes_error = $3,
			changes_until = CASE WHEN $2 <> 'failed' THEN $4 ELSE changes_until END WHERE id = $1`, id, status, msg, watermark); err != nil {
			return err
		}
		if baseline {
			return nil
		}
		for i, ch := range news {
			if i == MaxEventsPerRun {
				c.Log.Info("clouds risky changes: more new changes than events", "subscription", subID, "new", len(news))
				break
			}
			what := ch.Operation
			if ch.Detail != "" {
				what += " (" + ch.Detail + ")"
			}
			if err := notify.Emit(ctx, tx, notify.Event{
				Type:   notify.CloudRiskyChange,
				Key:    fmt.Sprintf("%s:%s:%s:%s", notify.CloudRiskyChange, id, ch.Source, ch.EventID),
				Title:  "Risky change · " + what + " · " + ch.ResourceName,
				Link:   "/clouds/azure/" + subID + "?tab=changes",
				Fields: map[string]string{"Subscription": subName, "Resource": ch.ResourceName, "Change": what},
				Seq:    i,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}
