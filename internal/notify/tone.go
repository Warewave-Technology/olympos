package notify

// Tone is what an event means for whoever reads it, shown before its title
// (an emoji in Slack) so that a failure and a success do not look alike.
type Tone string

const (
	// ToneFailure: something broke or is at risk and needs someone now.
	ToneFailure Tone = "failure"
	// ToneWarning: degraded, incomplete or due soon; look at it today.
	ToneWarning Tone = "warning"
	// ToneSuccess: something finished well, or recovered.
	ToneSuccess Tone = "success"
	// ToneInfo: a change or a step of a process, for the record.
	ToneInfo Tone = "info"
)

// tones holds every event of the Catalog (TestEveryEventHasATone).
var tones = map[string]Tone{
	BackupFailed:    ToneFailure,
	BackupPartial:   ToneWarning,
	BackupMissed:    ToneWarning,
	BackupSucceeded: ToneSuccess,
	BackupUnlocked:  ToneWarning,

	CROpened:   ToneInfo,
	CRExpiring: ToneWarning,
	CRApproved: ToneInfo,
	CRRejected: ToneInfo,
	CRExpired:  ToneWarning,
	CRFailed:   ToneFailure,

	RestoreRequested:  ToneInfo,
	RestoreApproved:   ToneInfo,
	RestoreRejected:   ToneInfo,
	RestoreStarted:    ToneInfo,
	RestoreSucceeded:  ToneSuccess,
	RestoreFailed:     ToneFailure,
	RestoreBreakGlass: ToneWarning,

	VaultUnmanagedWrite: ToneWarning,
	AuditNewFindings:    ToneWarning,
	VulnCritical:        ToneFailure,
	SensitiveDataFound:  ToneWarning,
	SecretFindings:      ToneWarning,
	AgentOffline:        ToneFailure,
	AgentOnline:         ToneSuccess,
	AgentFlapping:       ToneWarning,
	GrantChanged:        ToneInfo,
	GrantStale:          ToneWarning,
	SASExpiring:         ToneWarning,

	SyntheticFailing:            ToneFailure,
	SyntheticCritical:           ToneFailure,
	SyntheticRecovered:          ToneSuccess,
	ProbeOffline:                ToneFailure,
	ProbeOnline:                 ToneSuccess,
	SyntheticCredentialExpiring: ToneWarning,
	SyntheticCredentialBroken:   ToneFailure,
	SyntheticCredentialRestored: ToneSuccess,
	SyntheticAllowlistChanged:   ToneInfo,

	RuntimeIncidentOpened:    ToneFailure,
	RuntimeIncidentEscalated: ToneFailure,
	RuntimeSensorDegraded:    ToneWarning,
	RuntimeSensorRecovered:   ToneSuccess,
	RuntimeExceptionChanged:  ToneInfo,
	RuntimeBaselineReady:     ToneInfo,

	AuthLogin:                    ToneInfo,
	AuthLoginFailed:              ToneWarning,
	AuthLocked:                   ToneWarning,
	UserCreated:                  ToneInfo,
	UserInviteReissued:           ToneInfo,
	UserPasswordReset:            ToneInfo,
	UserMFAReset:                 ToneInfo,
	UserDisabled:                 ToneInfo,
	UserEnabled:                  ToneInfo,
	UserUnlocked:                 ToneInfo,
	UserStale:                    ToneWarning,
	UserRecoveryCodesRegenerated: ToneInfo,
	UserRecoveryCodeUsed:         ToneWarning,
	AuthModeChanged:              ToneWarning,

	ReportArchiveFailed:      ToneFailure,
	ReportVerificationFailed: ToneFailure,
	ReportScopeRefused:       ToneFailure,
	ReportSent:               ToneSuccess,
	ReportFailed:             ToneFailure,
	SMTPConfigChanged:        ToneInfo,

	RestoreRunnerOffline:   ToneFailure,
	RestoreRunnerOnline:    ToneSuccess,
	RestoreRunnerDuplicate: ToneFailure,

	RestoreTestSucceeded:        ToneSuccess,
	RestoreTestFailed:           ToneFailure,
	RestoreTestCleanupFailed:    ToneFailure,
	RestoreTestCleanupAbandoned: ToneFailure,
	RestoreTestCleanedUp:        ToneSuccess,

	QueueConsumerLag:              ToneWarning,
	QueueConsumerLagResolved:      ToneSuccess,
	QueueConsumerStuck:            ToneFailure,
	QueueConsumerStuckResolved:    ToneSuccess,
	QueueStreamLimit:              ToneWarning,
	QueueStreamLimitResolved:      ToneSuccess,
	QueueSlowConsumer:             ToneWarning,
	QueueSlowConsumerResolved:     ToneSuccess,
	QueueServerDown:               ToneFailure,
	QueueServerDownResolved:       ToneSuccess,
	QueueRouteDown:                ToneWarning,
	QueueRouteDownResolved:        ToneSuccess,
	QueueReplicaBehind:            ToneWarning,
	QueueReplicaBehindResolved:    ToneSuccess,
	QueueStorageHigh:              ToneWarning,
	QueueStorageHighResolved:      ToneSuccess,
	QueueCollectionFailed:         ToneFailure,
	QueueCollectionFailedResolved: ToneSuccess,

	CloudSelfWriteAccess:   ToneWarning,
	CloudCollectionFailed:  ToneFailure,
	CloudFindingNew:        ToneWarning,
	CloudExposureNew:       ToneWarning,
	CloudAKSUnmanaged:      ToneWarning,
	CloudRiskyChange:       ToneWarning,
	CostBudgetThreshold:    ToneWarning,
	CostForecastOverBudget: ToneWarning,
	CostDailySpike:         ToneWarning,
	CostNewCostlyResource:  ToneWarning,
	CostIdleResource:       ToneWarning,

	DisplayPaired:  ToneInfo,
	DisplayRevoked: ToneInfo,
	DisplayRenewed: ToneInfo,
	DisplayOffline: ToneWarning,
}

// ToneOf returns an event type's tone; an event outside the Catalog is info.
func ToneOf(eventType string) Tone {
	if t, ok := tones[eventType]; ok {
		return t
	}
	return ToneInfo
}

// HasTone reports whether tones names eventType.
func HasTone(eventType string) bool {
	_, ok := tones[eventType]
	return ok
}

// tone is the message's tone: a test message is a success (it arrived).
func (m Message) tone() Tone {
	if m.Test {
		return ToneSuccess
	}
	return ToneOf(m.EventType)
}
