package notify

// CatalogEntry describes one event type for the routing UI.
type CatalogEntry struct {
	EventType   string `json:"event_type"`
	Description string `json:"description"`
	// OptIn is true for events that are noisy by nature and never routed
	// by default (backup.succeeded).
	OptIn bool `json:"opt_in"`
}

var descriptions = map[string]string{
	BackupFailed:        "A backup run failed.",
	BackupPartial:       "A backup was written to some of its destinations but not all.",
	BackupMissed:        "A scheduled backup run did not start (scheduler down or overlap).",
	BackupSucceeded:     "A backup run succeeded. Opt-in: noisy, off unless routed explicitly.",
	BackupUnlocked:      "A backup was written to an S3 bucket whose Object Lock configuration the key may not read: Olympos locked none of its objects (one message per destination and day).",
	CROpened:            "A Vault change request was opened and waits for approval.",
	CRExpiring:          "A change request expires in 12 hours without a decision.",
	CRApproved:          "A change request was approved.",
	CRRejected:          "A change request was rejected.",
	CRExpired:           "A change request expired before a decision.",
	CRFailed:            "An approved change request failed to apply.",
	RestoreRequested:    "A restore request was opened and waits for approval.",
	RestoreApproved:     "A restore request was approved; the restore starts when the target's agent is connected.",
	RestoreRejected:     "A restore request was rejected.",
	RestoreStarted:      "An approved restore started writing to its target.",
	RestoreSucceeded:    "A restore finished successfully.",
	RestoreFailed:       "A restore failed (the databases it created stay on the target and are listed).",
	RestoreBreakGlass:   "An admin started a restore without a second person's approval (break-glass), with a justification.",
	VaultUnmanagedWrite: "A secret changed in Vault outside Olympos (drift).",
	AuditNewFindings:    "An audit run found new findings.",
	VulnCritical:        "A running image has a new critical vulnerability.",
	SensitiveDataFound:  "A ConfigMap holds what looks like a credential (one message per cluster and scan).",
	SecretFindings:      "The Secret inventory found unused Secrets or legacy service account tokens (one message per cluster and scan).",
	AgentOffline:        "A cluster agent has been offline for 5 minutes (configurable: agents.offlineAlertAfter).",
	AgentOnline:         "A cluster agent is back online after an agent.offline alert.",
	AgentFlapping:       "A cluster agent disconnected more than 5 times in 30 minutes.",
	GrantChanged:        "A role grant was added or revoked.",
	GrantStale:          "A grant belongs to a disabled or deleted Entra account.",
	SASExpiring:         "A destination SAS token expires soon (14 and 3 days before) or has expired.",

	SyntheticFailing:            "A synthetic scenario failed on a cluster several runs in a row (one message per scenario, clusters grouped).",
	SyntheticCritical:           "A synthetic scenario is failing on several clusters at the same time (fleet alert).",
	SyntheticRecovered:          "A failing synthetic scenario passes again.",
	ProbeOffline:                "A cluster's synthetic monitoring probe has been offline for 5 minutes (configurable: synthetic.probeOfflineAlertAfter).",
	ProbeOnline:                 "A cluster's probe is back online after a probe.offline alert.",
	SyntheticCredentialExpiring: "A synthetic monitoring credential expires soon (14 and 3 days before).",
	SyntheticCredentialBroken:   "A synthetic monitoring credential cannot be resolved (one message per credential; after 30 minutes when Key Vault is unavailable).",
	SyntheticCredentialRestored: "A synthetic monitoring credential that could not be resolved resolves again.",
	SyntheticAllowlistChanged:   "The host allowlist of synthetic monitoring changed: what the probes may reach.",

	RuntimeIncidentOpened:    "Runtime detection (Falco) opened a Critical or High incident on a workload: one message per incident, never one per event.",
	RuntimeIncidentEscalated: "An open runtime incident rose to High or Critical.",
	RuntimeSensorDegraded:    "A node's runtime sensor has not been running for 10 minutes, or drops events: nothing that runs there is fully detected.",
	RuntimeSensorRecovered:   "A node's runtime sensor runs again after a runtime.sensor_degraded alert.",
	RuntimeExceptionChanged:  "A runtime detection exception was created, edited, deleted or expired: what Falco events open incidents changed.",
	RuntimeBaselineReady:     "Workloads of a cluster finished learning their process baseline: a program they did not run while learning now opens an incident (one message per cluster and day).",

	AuthLogin:                    "A local user signed in (local accounts).",
	AuthLoginFailed:              "Failed sign-ins of local accounts, summed per username and 10 minutes (the activity log has each one).",
	AuthLocked:                   "A local account was locked after 5 failed sign-ins (15 min, doubling up to 24 h).",
	UserCreated:                  "An admin or the server CLI created a local user.",
	UserInviteReissued:           "A new setup link was issued for an invited local user.",
	UserPasswordReset:            "A local user's password was reset (their sessions ended).",
	UserMFAReset:                 "A local user's two-step verification was reset (their sessions ended).",
	UserDisabled:                 "A local user was disabled: sessions ended, grants stop authorizing.",
	UserEnabled:                  "A disabled or stale local user was enabled again.",
	UserUnlocked:                 "An admin or the server CLI unlocked a locked local account.",
	UserStale:                    "A local user did not sign in for 90 days (auth.local.inactivityStale): their grants stop authorizing.",
	UserRecoveryCodesRegenerated: "A local user made new recovery codes; the old ones stopped working.",
	UserRecoveryCodeUsed:         "A local user signed in with a recovery code.",
	AuthModeChanged:              "The server started in another sign-in mode (auth.mode): the other mode's grants stopped authorizing.",

	ReportArchiveFailed:      "A scheduled report could not be signed or written to its archive destination after 10 attempts (about 8 hours).",
	ReportVerificationFailed: "An archived report was refused: its report.json, PDF or manifest changed, or its signature does not verify (one message per report and day). Nothing of it is shown.",
	ReportScopeRefused:       "A scheduled report was not made: whoever saved its definition last no longer holds report-admin (or admin) over its scope. The run fails; save the definition again with the scope, or narrow it.",
	ReportSent:               "A scheduled report was accepted for every recipient: by the mail server for each email address (not a confirmation of delivery to the mailbox) and by Slack for its channel.",
	ReportFailed:             "A scheduled report could not be sent to some or all of its recipients: a mail server refused them (5xx), kept deferring them (4xx, after 3 retries), or Slack did not take the post. The report stays in the archive.",
	SMTPConfigChanged:        "The outgoing email settings (Settings › Email) changed: server, encryption, sign-in, sender, CA or allowed recipient domains.",

	RestoreRunnerOffline:   "A restore runner has been offline for 5 minutes (configurable: restoreRunners.offlineAlertAfter).",
	RestoreRunnerOnline:    "A restore runner is back online after a restore_runner.offline alert.",
	RestoreRunnerDuplicate: "A connection or renewal with a restore runner's identity was refused: a second connection from another host while the runner was connected, a certificate renewal while the runner was connected, or a superseded certificate. Its identity file may have been copied (at most one message per runner and 30 minutes).",

	RestoreTestSucceeded:        "A restore test of a backup job succeeded: its latest backup restored into a throwaway server on a restore runner and the checks passed. Opt-in: sent for jobs with notify on success, off unless routed explicitly.",
	RestoreTestCleanupFailed:    "A restore runner did not confirm the removal of a restore test's server and data within 10 minutes, or went away: the data stays on the runner until it reconnects and removes it (restore_test.cleaned_up then), and the runner takes no test meanwhile.",
	RestoreTestFailed:           "A restore test of a backup job failed: the latest backup did not restore into a throwaway server on a restore runner, a check of what was restored failed, or there was no backup to test.",
	RestoreTestCleanupAbandoned: "A restore runner was revoked while the data of a restore test was still on it: the server can no longer remove it. The restored data stays on the runner's VM until someone wipes or destroys the VM.",
	RestoreTestCleanedUp:        "A restore runner removed a restore test's server and data after a restore_test.cleanup_failed alert.",

	QueueConsumerLag:              "A NATS consumer's pending messages grow for 15 minutes and are above 1,000 (thresholds in Settings › Queues; consumers that open together share a message).",
	QueueConsumerLagResolved:      "A NATS consumer whose lag grew is no longer growing past its threshold, or the alert was turned off.",
	QueueConsumerStuck:            "A NATS consumer has its ack pending at max_ack_pending for 5 minutes and no ack for as long: it is stuck on acks, not slow on delivery.",
	QueueConsumerStuckResolved:    "A NATS consumer that was stuck on acks acks again, or the alert was turned off.",
	QueueStreamLimit:              "A NATS stream's messages, bytes or age reached 90 % of its limit (discard old: its oldest messages are being dropped).",
	QueueStreamLimitResolved:      "A NATS stream is below its limit threshold again, or the alert was turned off.",
	QueueSlowConsumer:             "A NATS server closed a slow consumer (one message per server; names the clients when the server still lists them).",
	QueueSlowConsumerResolved:     "A NATS server had no slow consumer for 15 minutes after a queue.slow_consumer alert.",
	QueueServerDown:               "Fewer NATS servers answer than the workload's replicas, for 2 minutes.",
	QueueServerDownResolved:       "Every NATS server of a cluster answers again after a queue.server_down alert.",
	QueueRouteDown:                "A NATS server has no route to another server that answers, for 2 minutes.",
	QueueRouteDownResolved:        "The routes between the NATS servers that answer are complete again.",
	QueueReplicaBehind:            "A NATS stream replica, or a meta cluster peer, is not current as its leader sees it, for 5 minutes (no quorum: critical).",
	QueueReplicaBehindResolved:    "The replicas of a NATS stream or of the meta cluster are current again.",
	QueueStorageHigh:              "A NATS server's JetStream store reached 85 % of its max.",
	QueueStorageHighResolved:      "A NATS server's JetStream store is below its threshold again.",
	QueueCollectionFailed:         "No NATS server of a cluster answered 3 collections in a row (not while its agent is offline: agent.offline alerts for that).",
	QueueCollectionFailedResolved: "A NATS cluster is collected again after a queue.collection_failed alert.",
	CloudSelfWriteAccess:          "Olympos's Azure identity for Clouds holds a role that can write on a monitored subscription (at most once a day). Clouds never writes, but the identity should be read-only.",
	CloudCollectionFailed:         "The inventory, the posture or the cost read of an Azure subscription failed 3 times in a row.",
	CostBudgetThreshold:           "An Azure subscription's cost this month reached a threshold of its budget (Azure's, else the Olympos budget; 80 % and 100 % by default), once a month per threshold.",
	CostForecastOverBudget:        "An Azure subscription's cost forecast for the month is above its budget (at most once a day).",
	CostDailySpike:                "A service's daily cost in an Azure subscription was far above its 14-day median (1.5 × and 100 more by default; at most once a day).",
	CostNewCostlyResource:         "A new Azure resource costs more than a monthly amount in its first days (at most once a day).",
	CostIdleResource:              "A new idle or orphaned Azure resource (an unattached disk, an unassociated public IP, …) costs more than a monthly amount (at most once a day).",
	CloudFindingNew:               "A new high cloud finding on an Azure subscription (an Olympos rule, Defender for Cloud, Azure Policy or Advisor).",
	CloudExposureNew:              "An Azure resource became reachable from the internet (a new exposure finding).",
	CloudAKSUnmanaged:             "An AKS cluster that is not in Olympos appeared in an Azure subscription.",
	CloudRiskyChange:              "A risky change in an Azure subscription: an NSG rule, a role assignment, public access, Key Vault access, a deleted resource lock or a deleted diagnostic setting.",
	DisplayPaired:                 "A display (a screen showing a Metrics playlist without anyone signed in) was paired.",
	DisplayRevoked:                "A display's token was revoked: by its operator, an admin, or because its owner lost operator on its clusters.",
	DisplayRenewed:                "A display was renewed for another 90 days.",
	DisplayOffline:                "A paired display has not been seen for 24 hours (once until it is seen again).",
}

// IsOptIn reports whether an event type is opt-in.
func IsOptIn(eventType string) bool {
	return eventType == BackupSucceeded || eventType == RestoreTestSucceeded
}

// Known reports whether eventType is in the catalog.
func Known(eventType string) bool {
	_, ok := descriptions[eventType]
	return ok
}

// CatalogEntries returns the catalog in display order.
func CatalogEntries() []CatalogEntry {
	out := make([]CatalogEntry, 0, len(Catalog))
	for _, t := range Catalog {
		out = append(out, CatalogEntry{EventType: t, Description: descriptions[t], OptIn: IsOptIn(t)})
	}
	return out
}
