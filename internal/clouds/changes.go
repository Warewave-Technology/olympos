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
	// MaxChangeEvents bounds the Activity Log events one run reads.
	MaxChangeEvents = 20000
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
	defer func() {
		if rec := recover(); rec != nil {
			c.Log.Error("clouds risky changes panic", "subscription", subID, "panic", rec, "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", rec)
		}
		if err != nil {
			status, msg = "failed", trimErr(err)
		}
		if serr := c.store(context.WithoutCancel(ctx), id, subID, subName, now, baseline, status, msg, found); serr != nil && err == nil {
			err = serr
		}
	}()
	cl, err := c.client(ctx, conn)
	if err != nil {
		return err
	}
	r := &azure.Reader{C: cl}
	truncated, err := r.ActivityLog(ctx, subID, from, now, MaxChangeEvents, func(e azure.ActivityEvent) error {
		if ch, ok := FromActivity(e); ok {
			found = append(found, ch)
		}
		return nil
	})
	if err != nil {
		return err
	}
	pa, t2, err := r.PublicAccessChanges(ctx, subID, from, now, MaxChangeEvents)
	if err != nil {
		return err
	}
	for _, x := range pa {
		found = append(found, FromResourceChange(x))
	}
	if truncated || t2 {
		status, msg = "partial", "more changes than the limit in one run"
	}
	return nil
}

// store writes a run's changes (each once), moves the window on unless the
// run failed, and sends cloud.risky_change for new ones (not on the
// first run, which is the baseline). The event never names the caller.
func (c *Changes) store(ctx context.Context, id uuid.UUID, subID, subName string, now time.Time, baseline bool, status, msg string, found []RiskyChange) error {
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
			changes_until = CASE WHEN $2 <> 'failed' THEN $4 ELSE changes_until END WHERE id = $1`, id, status, msg, now); err != nil {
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
