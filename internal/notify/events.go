// Package notify implements the transactional outbox, the dispatcher and the
// Slack sink (SPEC §14).
package notify

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// Event types (v1 catalog).
const (
	BackupFailed        = "backup.failed"
	BackupPartial       = "backup.partial"
	BackupMissed        = "backup.missed"
	BackupSucceeded     = "backup.succeeded"
	BackupUnlocked      = "backup.unlocked"
	CROpened            = "cr.opened"
	CRExpiring          = "cr.expiring"
	CRApproved          = "cr.approved"
	CRRejected          = "cr.rejected"
	CRExpired           = "cr.expired"
	CRFailed            = "cr.failed"
	RestoreRequested    = "restore.requested"
	RestoreApproved     = "restore.approved"
	RestoreRejected     = "restore.rejected"
	RestoreStarted      = "restore.started"
	RestoreSucceeded    = "restore.succeeded"
	RestoreFailed       = "restore.failed"
	RestoreBreakGlass   = "restore.break_glass"
	VaultUnmanagedWrite = "vault.unmanaged_write"
	AuditNewFindings    = "audit.new_findings"
	VulnCritical        = "vuln.critical"
	SensitiveDataFound  = "sensitive_data.found"
	SecretFindings      = "secret.new_findings"
	AgentOffline        = "agent.offline"
	AgentOnline         = "agent.online"
	AgentFlapping       = "agent.flapping"
	GrantChanged        = "grant.changed"
	GrantStale          = "grant.stale"
	SASExpiring         = "sas.expiring"

	// Synthetic monitoring (docs/design/synthetic-monitoring.md §5, §6.1).
	SyntheticFailing            = "synthetic.failing"
	SyntheticCritical           = "synthetic.critical"
	SyntheticRecovered          = "synthetic.recovered"
	ProbeOffline                = "probe.offline"
	ProbeOnline                 = "probe.online"
	SyntheticCredentialExpiring = "synthetic.credential_expiring"
	SyntheticCredentialBroken   = "synthetic.credential_broken"
	SyntheticCredentialRestored = "synthetic.credential_restored"
	SyntheticAllowlistChanged   = "synthetic.allowlist_changed"

	// Runtime detection (docs/design/runtime-security.md › Alerts).
	RuntimeIncidentOpened    = "runtime.incident_opened"
	RuntimeIncidentEscalated = "runtime.incident_escalated"
	RuntimeSensorDegraded    = "runtime.sensor_degraded"
	RuntimeSensorRecovered   = "runtime.sensor_recovered"
	RuntimeExceptionChanged  = "runtime.exception_changed"
	RuntimeBaselineReady     = "runtime.baseline_ready"

	// Local accounts (docs/design/local-auth.md §7). Routed by default to
	// wherever grant.changed goes (migration 00030).
	AuthLogin                    = "auth.login"
	AuthLoginFailed              = "auth.login_failed"
	AuthLocked                   = "auth.locked"
	UserCreated                  = "user.created"
	UserInviteReissued           = "user.invite_reissued"
	UserPasswordReset            = "user.password_reset"
	UserMFAReset                 = "user.mfa_reset"
	UserDisabled                 = "user.disabled"
	UserEnabled                  = "user.enabled"
	UserUnlocked                 = "user.unlocked"
	UserStale                    = "user.stale"
	UserRecoveryCodesRegenerated = "user.recovery_codes_regenerated"
	UserRecoveryCodeUsed         = "user.recovery_code_used"
	AuthModeChanged              = "auth.mode_changed"

	// Scheduled reports (docs/design/scheduled-reports.md, milestones E and
	// F). Routed by default to wherever backup.failed goes (migrations 00039
	// and 00040).
	ReportArchiveFailed      = "report.archive_failed"
	ReportVerificationFailed = "report.verification_failed"
	ReportScopeRefused       = "report.scope_refused"
	// Milestone G: report.failed goes wherever backup.failed goes,
	// report.sent has no default route (migration 00041).
	ReportSent   = "report.sent"
	ReportFailed = "report.failed"

	// Outgoing email (Settings › Email, docs/design/local-auth.md §6). Routed
	// by default to wherever grant.changed goes (migration 00041).
	SMTPConfigChanged = "smtp.config_changed"

	// Restore runners (docs/design/restore-tests.md). The two failure
	// events go wherever backup.failed goes (migration 00043).
	RestoreRunnerOffline   = "restore_runner.offline"
	RestoreRunnerOnline    = "restore_runner.online"
	RestoreRunnerDuplicate = "restore_runner.duplicate_connection"

	// Restore tests (docs/design/restore-tests.md). restore_test.failed,
	// restore_test.cleanup_failed and restore_test.cleanup_abandoned go
	// wherever backup.failed goes (migration 00044); restore_test.cleaned_up
	// has no default route. restore_test.succeeded is opt-in like
	// backup.succeeded: the job's notify_on_success and a route.
	RestoreTestSucceeded        = "restore_test.succeeded"
	RestoreTestFailed           = "restore_test.failed"
	RestoreTestCleanupFailed    = "restore_test.cleanup_failed"
	RestoreTestCleanupAbandoned = "restore_test.cleanup_abandoned"
	RestoreTestCleanedUp        = "restore_test.cleaned_up"

	// Queues (docs/design/queues-nats.md › Alerts, SPEC §21.5): each alert
	// with its own resolved event. No default route: Settings › Queues
	// writes the routes of an alert and its resolved event together.
	QueueConsumerLag              = "queue.consumer_lag"
	QueueConsumerLagResolved      = "queue.consumer_lag_resolved"
	QueueConsumerStuck            = "queue.consumer_stuck"
	QueueConsumerStuckResolved    = "queue.consumer_stuck_resolved"
	QueueStreamLimit              = "queue.stream_limit"
	QueueStreamLimitResolved      = "queue.stream_limit_resolved"
	QueueSlowConsumer             = "queue.slow_consumer"
	QueueSlowConsumerResolved     = "queue.slow_consumer_resolved"
	QueueServerDown               = "queue.server_down"
	QueueServerDownResolved       = "queue.server_down_resolved"
	QueueRouteDown                = "queue.route_down"
	QueueRouteDownResolved        = "queue.route_down_resolved"
	QueueReplicaBehind            = "queue.replica_behind"
	QueueReplicaBehindResolved    = "queue.replica_behind_resolved"
	QueueStorageHigh              = "queue.storage_high"
	QueueStorageHighResolved      = "queue.storage_high_resolved"
	QueueCollectionFailed         = "queue.collection_failed"
	QueueCollectionFailedResolved = "queue.collection_failed_resolved"

	// Clouds (SPEC §22, v0.10). No default route.
	CloudSelfWriteAccess  = "cloud.self_write_access"
	CloudCollectionFailed = "cloud.collection_failed"
	// C2: posture and risky changes.
	CloudFindingNew   = "cloud.finding_new"
	CloudExposureNew  = "cloud.exposure_new"
	CloudAKSUnmanaged = "cloud.aks_unmanaged"
	CloudRiskyChange  = "cloud.risky_change"
	// C3: cost. At most one per rule and subscription a day.
	CostBudgetThreshold    = "cost.budget_threshold"
	CostForecastOverBudget = "cost.forecast_over_budget"
	CostDailySpike         = "cost.daily_spike"
	CostNewCostlyResource  = "cost.new_costly_resource"
	CostIdleResource       = "cost.idle_resource"

	// Metrics displays (SPEC §23.8): routed like grant.changed on upgrade
	// (migration 00063).
	DisplayPaired  = "display.paired"
	DisplayRevoked = "display.revoked"
	DisplayRenewed = "display.renewed"
	DisplayOffline = "display.offline"

	// ReportDelivery is not in the catalog and never routed: it is the work
	// of delivering one report run to one channel, done by a Handler.
	ReportDelivery = "report.delivery"
)

// Catalog lists every event type, in display order. backup.succeeded and
// restore_test.succeeded are opt-in: they have no default route.
var Catalog = []string{
	BackupFailed, BackupPartial, BackupMissed, BackupSucceeded, BackupUnlocked, CROpened, CRExpiring, CRApproved, CRRejected, CRExpired, CRFailed,
	RestoreRequested, RestoreApproved, RestoreRejected, RestoreStarted, RestoreSucceeded, RestoreFailed, RestoreBreakGlass,
	VaultUnmanagedWrite, AuditNewFindings, VulnCritical, SensitiveDataFound, SecretFindings, AgentOffline, AgentOnline, AgentFlapping, GrantChanged, GrantStale, SASExpiring,
	SyntheticFailing, SyntheticCritical, SyntheticRecovered, ProbeOffline, ProbeOnline, SyntheticCredentialExpiring,
	SyntheticCredentialBroken, SyntheticCredentialRestored, SyntheticAllowlistChanged,
	RuntimeIncidentOpened, RuntimeIncidentEscalated, RuntimeSensorDegraded, RuntimeSensorRecovered, RuntimeExceptionChanged, RuntimeBaselineReady,
	AuthLogin, AuthLoginFailed, AuthLocked, UserCreated, UserInviteReissued, UserPasswordReset, UserMFAReset,
	UserDisabled, UserEnabled, UserUnlocked, UserStale, UserRecoveryCodesRegenerated, UserRecoveryCodeUsed, AuthModeChanged,
	ReportArchiveFailed, ReportVerificationFailed, ReportScopeRefused, ReportSent, ReportFailed, SMTPConfigChanged,
	RestoreRunnerOffline, RestoreRunnerOnline, RestoreRunnerDuplicate,
	RestoreTestSucceeded, RestoreTestFailed, RestoreTestCleanupFailed, RestoreTestCleanupAbandoned, RestoreTestCleanedUp,
	QueueConsumerLag, QueueConsumerLagResolved, QueueConsumerStuck, QueueConsumerStuckResolved, QueueStreamLimit, QueueStreamLimitResolved,
	QueueSlowConsumer, QueueSlowConsumerResolved, QueueServerDown, QueueServerDownResolved, QueueRouteDown, QueueRouteDownResolved,
	QueueReplicaBehind, QueueReplicaBehindResolved, QueueStorageHigh, QueueStorageHighResolved, QueueCollectionFailed,
	QueueCollectionFailedResolved,
	CloudSelfWriteAccess, CloudCollectionFailed, CloudFindingNew, CloudExposureNew, CloudAKSUnmanaged, CloudRiskyChange,
	CostBudgetThreshold, CostForecastOverBudget, CostDailySpike, CostNewCostlyResource, CostIdleResource,
	DisplayPaired, DisplayRevoked, DisplayRenewed, DisplayOffline,
}

// Event is what modules emit. Payload MUST NOT contain secret values or
// their fingerprints: a fingerprint lets whoever reads the channel test
// guesses (docs/security-model.md, change requests).
type Event struct {
	Type string
	// Key makes delivery idempotent: emitting the same key twice is a no-op.
	// Default: random.
	Key string
	// ChannelID overrides routing (jobs/schedules with their own channel).
	ChannelID *uuid.UUID
	// Title is the one-line message; Link is a path under publicURL.
	Title   string
	Link    string
	Fields  map[string]string
	Payload map[string]any
	// Seq orders the events one transaction emits: the row's created_at
	// and next_attempt_at are now() plus Seq microseconds, so that the
	// dispatcher delivers them in that order (now() is the same for the
	// whole transaction). Zero: now().
	Seq int
}

// Emit writes the event to the outbox in the caller's transaction.
func Emit(ctx context.Context, q store.Querier, e Event) error {
	if e.Type == "" {
		return fmt.Errorf("event type required")
	}
	if e.Key == "" {
		e.Key = e.Type + ":" + uuid.NewString()
	}
	body := map[string]any{"title": e.Title, "link": e.Link, "fields": e.Fields}
	for k, v := range e.Payload {
		body[k] = v
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `INSERT INTO outbox (event_type, payload, channel_id, idempotency_key, created_at, next_attempt_at)
		VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5), now() + make_interval(secs => $5))
		ON CONFLICT (idempotency_key) DO NOTHING`, e.Type, b, e.ChannelID, e.Key, float64(e.Seq)/1e6)
	return err
}
