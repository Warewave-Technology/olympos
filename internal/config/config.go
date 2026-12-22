// Package config loads server configuration from a YAML file (Helm values
// render it) with OLYMPOS_* environment overrides for a few deploy-time keys.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Warewave-Technology/olympos/internal/devbuild"
)

// Server is the olympos-server configuration (SPEC §2.1).
type Server struct {
	PublicURL       string `yaml:"publicURL"`
	AgentGatewayURL string `yaml:"agentGatewayURL"`
	// DevMode enables the local Key Vault, the dev login and plain HTTP
	// cookies. Only development builds (-tags dev) accept it (F6).
	DevMode bool `yaml:"devMode"`

	// Experimental features. MultiReplica allows more than one server
	// instance on the same database (v0.1 supports one, F5).
	Experimental struct {
		MultiReplica bool `yaml:"multiReplica"`
	} `yaml:"experimental"`

	Listen struct {
		HTTP    string `yaml:"http"`    // user-facing, default :8080 (TLS terminated by ingress)
		Gateway string `yaml:"gateway"` // agent gateway, default :8443
		Metrics string `yaml:"metrics"` // /metrics, /healthz, /readyz; default :9090
		// Ingest is the address of the S3 endpoint of native ClickHouse
		// backups, default :9444. The endpoint is on only when ingest.url is
		// set.
		Ingest string `yaml:"ingest"`
		// TLSCertFile/TLSKeyFile serve the UI over HTTPS directly (systemd
		// install, no ingress). Reloaded on SIGHUP.
		TLSCertFile string `yaml:"tlsCertFile"`
		TLSKeyFile  string `yaml:"tlsKeyFile"`
		// TrustedProxyHops is the number of proxies in front of the UI
		// listener that append to X-Forwarded-For; the client is the entry
		// the outermost one added. See ProxyHops for the default.
		TrustedProxyHops *int `yaml:"trustedProxyHops"`
	} `yaml:"listen"`

	// Auth selects the sign-in mode (docs/design/local-auth.md). One install
	// runs exactly one mode.
	Auth Auth `yaml:"auth"`

	// Entra is read only in entra mode. It stays top-level, not under auth,
	// so configs from before v0.5 keep working (local-auth decision 6).
	Entra struct {
		TenantID        string `yaml:"tenantID"`
		ClientID        string `yaml:"clientID"`
		ClientSecretRef string `yaml:"clientSecretRef"`
		// AuthorityHost defaults to https://login.microsoftonline.com.
		AuthorityHost string `yaml:"authorityHost"`
		// GraphURL defaults to https://graph.microsoft.com.
		GraphURL string `yaml:"graphURL"`
	} `yaml:"entra"`

	// BootstrapAdmins: Entra object IDs, entra mode only.
	BootstrapAdmins []string `yaml:"bootstrapAdmins"`

	KeyVault struct {
		Provider       string `yaml:"provider"` // azure (default) | local (dev only)
		Name           string `yaml:"name"`
		KEKName        string `yaml:"kekName"`
		HMACSecretName string `yaml:"hmacSecretName"`
		// ManifestKeyName is the Key Vault key that signs backup manifests,
		// default olympos-manifest.
		ManifestKeyName string `yaml:"manifestKeyName"`
		// ReportSigningKeyName is the Key Vault key that signs the manifests
		// of archived reports, default olympos-report-signing.
		ReportSigningKeyName string `yaml:"reportSigningKeyName"`
		LocalDir             string `yaml:"localDir"`
		// ManagedIdentityClientID selects the user-assigned identity.
		ManagedIdentityClientID string `yaml:"managedIdentityClientID"`
		// References lets users other than global admins enter kv://
		// references: each rule allows a glob on <vault>/<secret> for
		// clusters matching a label selector (security review #2). Without
		// rules only global admins may enter references.
		References []RefRule `yaml:"references"`
	} `yaml:"keyVault"`

	// Database: Olympos' own PostgreSQL. Default: the local server on the
	// same host over the Unix socket with peer auth (systemd install, F17).
	// The Helm chart sets dsn + passwordFile for its bundled PostgreSQL;
	// dsnRef (Key Vault) is for external databases.
	Database struct {
		DSNRef string `yaml:"dsnRef"`
		DSN    string `yaml:"dsn"`
		// PasswordFile holds the password for DSN (not in the DSN itself).
		PasswordFile string `yaml:"passwordFile"`
	} `yaml:"database"`

	Gateway struct {
		// TLSCertFile/TLSKeyFile: optional externally issued server cert.
		// When empty the internal CA issues one for the agentGatewayURL host.
		TLSCertFile string   `yaml:"tlsCertFile"`
		TLSKeyFile  string   `yaml:"tlsKeyFile"`
		ExtraSANs   []string `yaml:"extraSANs"`
	} `yaml:"gateway"`

	// Ingest is the endpoint ClickHouse writes native backups to and reads
	// them from (listen.ingest). It is served over TLS: from the files, or
	// else a certificate of the internal CA for the host of URL.
	Ingest Ingest `yaml:"ingest"`

	// TargetTLS configures how the server verifies targets' TLS certificates
	// (end-to-end through the tunnel). CABundleFile holds the CAs that issue
	// target certificates (PEM). Public CAs are trusted only with
	// SystemRoots: a target's TLS name comes from a Service annotation.
	TargetTLS struct {
		CABundleFile string `yaml:"caBundleFile"`
		SystemRoots  bool   `yaml:"systemRoots"`
	} `yaml:"targetTLS"`

	Slack struct {
		BotTokenRef string `yaml:"botTokenRef"`
		APIURL      string `yaml:"apiURL"` // tests only
	} `yaml:"slack"`

	DeadMansSwitch struct {
		URL string `yaml:"url"`
	} `yaml:"deadMansSwitch"`

	Backup struct {
		GlobalConcurrency     int    `yaml:"globalConcurrency"`
		PerClusterConcurrency int    `yaml:"perClusterConcurrency"`
		PgDumpDir             string `yaml:"pgDumpDir"` // contains <major>/bin/pg_dump
		// ClickHouseClient is the clickhouse binary restores run as
		// `<bin> client` (default "clickhouse" on PATH). Missing: the server
		// still starts and ClickHouse restores fail with a clear message.
		ClickHouseClient string `yaml:"clickhouseClient"`
		// NFSRoot holds the volumes NFS destinations may write to: every
		// first-level subdirectory is one mount (Helm mounts nfsMounts[].name
		// at <nfsRoot>/<name>). Default /var/lib/olympos/nfs.
		NFSRoot string `yaml:"nfsRoot"`
		// StorageCABundleFile adds private CAs (PEM) to the system roots for
		// S3 endpoints (e.g. MinIO / Ceph behind an internal CA). It is not
		// the targetTLS bundle: storage and targets are trusted separately.
		StorageCABundleFile string `yaml:"storageCABundleFile"`
		// S3PartSizeMiB is the multipart part size for S3 uploads of unknown
		// length (memory per running upload; max object = 10000 parts).
		// Default 32 (≈ 312 GiB per backup object), 5–5120.
		S3PartSizeMiB int `yaml:"s3PartSizeMiB"`
	} `yaml:"backup"`

	ChangeRequests struct {
		TTL time.Duration `yaml:"ttl"`
	} `yaml:"changeRequests"`

	// Agents: alert debounce (F18).
	Agents struct {
		// OfflineAlertAfter: agent.offline fires after this long offline
		// (default 5m). One agent.online follows when it comes back.
		OfflineAlertAfter time.Duration `yaml:"offlineAlertAfter"`
		// FlappingDisconnects within FlappingWindow fire agent.flapping
		// (defaults 5 and 30m).
		FlappingDisconnects int           `yaml:"flappingDisconnects"`
		FlappingWindow      time.Duration `yaml:"flappingWindow"`
	} `yaml:"agents"`

	Audit struct {
		KubescapeBin string `yaml:"kubescapeBin"`
		// KubescapeArtifacts: frameworks/controls downloaded at build time
		// (default /usr/share/olympos/kubescape-artifacts; F14, air-gapped).
		KubescapeArtifacts string `yaml:"kubescapeArtifacts"`
		PolarisBin         string `yaml:"polarisBin"`
	} `yaml:"audit"`

	Security struct {
		TrivyBin         string   `yaml:"trivyBin"`
		TrivyCacheDir    string   `yaml:"trivyCacheDir"`
		TrivyDBRepo      string   `yaml:"trivyDBRepo"`
		SystemNamespaces []string `yaml:"systemNamespaces"`
		// SecretsInventory: findings of the opt-in Secret inventory (F3).
		// ReportUnmanaged (default true) raises secret.unmanaged (info) for
		// Secrets not owned by External Secrets / Vault Secrets Operator /
		// sealed-secrets / cert-manager.
		SecretsInventory struct {
			ReportUnmanaged *bool `yaml:"reportUnmanaged"`
		} `yaml:"secretsInventory"`
	} `yaml:"security"`

	Synthetic Synthetic `yaml:"synthetic"`

	// Queues: collection of the NATS monitoring ports (SPEC §21.4).
	Queues Queues `yaml:"queues"`

	// Metrics: the reads of each cluster's Prometheus (SPEC §23.4, §23.6).
	Metrics Metrics `yaml:"metrics"`

	// Clouds: the Azure collector (SPEC §22). Nothing runs until an admin
	// connects Azure in Settings › Clouds.
	Clouds Clouds `yaml:"clouds"`

	// RestoreRunners: the restore runners' alert debounce
	// (docs/design/restore-tests.md).
	RestoreRunners struct {
		// OfflineAlertAfter: restore_runner.offline fires after a runner
		// has been offline this long (default 5m). One
		// restore_runner.online follows when it comes back.
		OfflineAlertAfter time.Duration `yaml:"offlineAlertAfter"`
	} `yaml:"restoreRunners"`

	// RestoreTests: the limits of restore tests (docs/design/restore-tests.md).
	RestoreTests struct {
		// StartWindow: a queued test that has not started by then fails as
		// "did not start" (default 2h).
		StartWindow time.Duration `yaml:"startWindow"`
		// PerRunner: tests one runner runs at once (default 1).
		PerRunner int `yaml:"perRunner"`
	} `yaml:"restoreTests"`

	// Reports: scheduled reports (docs/design/scheduled-reports.md).
	Reports struct {
		// TypstBin renders the report PDFs (default "typst" on PATH; the
		// image and the packages ship the pinned binary). Missing: the
		// server still starts and report PDFs fail with a clear message.
		TypstBin string `yaml:"typstBin"`
		// ArchiveRetentionYears is the report tier: how long an archived
		// report's objects are locked where the destination locks objects
		// (default 7). Keep the tier's lifecycle rule at least as long.
		ArchiveRetentionYears int `yaml:"archiveRetentionYears"`
		// MaxDefinitions is how many report definitions the install may
		// hold, disabled ones included (default 200), and
		// MaxDefinitionsPerOwner how many of them one person may own
		// (default 25), so that one report-admin cannot use up the rest.
		// Each enabled definition collects, archives and delivers a report
		// every period.
		MaxDefinitions         int `yaml:"maxDefinitions"`
		MaxDefinitionsPerOwner int `yaml:"maxDefinitionsPerOwner"`
	} `yaml:"reports"`

	// Email is outgoing email over SMTP, shared by everything that sends
	// email (docs/design/scheduled-reports.md, decision 15). With smtp.host
	// set here the file manages it: Settings › Email shows it read-only.
	// Without, an admin sets it in Settings › Email.
	Email Email `yaml:"email"`
}

// Email is the email block (internal/email checks it).
type Email struct {
	SMTP struct {
		Host string `yaml:"host"`
		// Port defaults to 587 (starttls) or 465 (tls).
		Port int `yaml:"port"`
		// Encryption is starttls (default) or tls (implicit). Plain SMTP
		// is not offered.
		Encryption string `yaml:"encryption"`
		// Auth is password (default when username is set) or none (relay
		// by source address).
		Auth        string `yaml:"auth"`
		Username    string `yaml:"username"`
		PasswordRef string `yaml:"passwordRef"`
		// From is the sender, "Name <address>" or an address.
		From    string `yaml:"from"`
		ReplyTo string `yaml:"replyTo"`
		// CAFile adds private CAs (PEM) to the system roots for the mail
		// server's certificate.
		CAFile string `yaml:"caFile"`
	} `yaml:"smtp"`
	// AllowedDomains are the recipient domains, matched exactly.
	AllowedDomains []string `yaml:"allowedDomains"`
	// MaxAttachmentMB: a larger PDF is left in the archive (default 10).
	MaxAttachmentMB int `yaml:"maxAttachmentMB"`
}

// Managed reports whether the file sets the SMTP server.
func (e Email) Managed() bool { return e.SMTP.Host != "" }

// Sign-in modes.
const (
	AuthLocal = "local"
	AuthEntra = "entra"
)

// Auth configures sign-in.
type Auth struct {
	// Mode is local (default since v0.5, owner decision) or entra.
	Mode  string    `yaml:"mode"`
	Local LocalAuth `yaml:"local"`
}

// LocalAuth configures local accounts (docs/design/local-auth.md §1). Read
// only in local mode. Zero values take the defaults.
type LocalAuth struct {
	SessionAbsolute Duration `yaml:"sessionAbsolute"` // default 8h
	SessionIdle     Duration `yaml:"sessionIdle"`     // default 30m
	InactivityStale Duration `yaml:"inactivityStale"` // default 90d
	InviteTTL       Duration `yaml:"inviteTTL"`       // default 24h
	// MaxConcurrentHashes bounds the argon2id hashes running at once, 64
	// MiB each (default 4, decision 13).
	MaxConcurrentHashes int `yaml:"maxConcurrentHashes"`
	// BreachCheck is reserved for the HIBP check (decision 16).
	BreachCheck string `yaml:"breachCheck"`
}

func (l *LocalAuth) defaults() {
	dur := func(p *Duration, v time.Duration) {
		if *p == 0 {
			*p = Duration(v)
		}
	}
	dur(&l.SessionAbsolute, 8*time.Hour)
	dur(&l.SessionIdle, 30*time.Minute)
	dur(&l.InactivityStale, 90*24*time.Hour)
	dur(&l.InviteTTL, 24*time.Hour)
	if l.MaxConcurrentHashes == 0 {
		l.MaxConcurrentHashes = 4
	}
}

func (l *LocalAuth) validate() []string {
	var errs []string
	if l.SessionAbsolute.D() < 5*time.Minute || l.SessionAbsolute.D() > 24*time.Hour {
		errs = append(errs, "auth.local.sessionAbsolute must be between 5m and 24h")
	}
	if l.SessionIdle.D() < time.Minute || l.SessionIdle > l.SessionAbsolute {
		errs = append(errs, "auth.local.sessionIdle must be at least 1m and not longer than sessionAbsolute")
	}
	if l.InactivityStale.D() < 7*24*time.Hour {
		errs = append(errs, "auth.local.inactivityStale must be at least 7d")
	}
	if l.InviteTTL.D() < 10*time.Minute || l.InviteTTL.D() > 7*24*time.Hour {
		errs = append(errs, "auth.local.inviteTTL must be between 10m and 7d")
	}
	if l.MaxConcurrentHashes < 1 || l.MaxConcurrentHashes > 64 {
		errs = append(errs, "auth.local.maxConcurrentHashes must be between 1 and 64")
	}
	if l.BreachCheck != "" {
		errs = append(errs, "auth.local.breachCheck is not available yet (planned); remove it")
	}
	return errs
}

// Duration is a time.Duration that also takes days, "90d".
type Duration time.Duration

// D is the duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalYAML takes a Go duration ("8h", "30m") or whole days ("90d").
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	s := strings.TrimSpace(n.Value)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var v int
		if _, err := fmt.Sscanf(days, "%d", &v); err != nil || fmt.Sprint(v) != days || v < 0 {
			return fmt.Errorf("invalid duration %q", s)
		}
		*d = Duration(time.Duration(v) * 24 * time.Hour)
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// EntraIgnored reports whether Entra settings are configured although the
// mode is local: an Entra install upgraded without auth.mode: entra
// (local-auth decision 7). The server and check-config warn about it.
func (c *Server) EntraIgnored() bool {
	return c.Auth.Mode == AuthLocal && (c.Entra.TenantID != "" || c.Entra.ClientID != "" || len(c.BootstrapAdmins) > 0)
}

// EntraIgnoredWarning is the text of that warning.
const EntraIgnoredWarning = "Entra ID settings (entra, bootstrapAdmins) are set but auth.mode is local, so Entra ID sign-in is off. " +
	"Since v0.5 the default mode is local: set auth.mode: entra to keep signing in with Entra ID, or remove the entra settings."

// Synthetic configures synthetic monitoring
// (docs/design/synthetic-monitoring.md). Zero values take the defaults.
type Synthetic struct {
	// RunRetention keeps runs and their step results (default 720h, 30
	// days), then only the hourly aggregates remain.
	RunRetention time.Duration `yaml:"runRetention"`
	// AggregateRetention keeps the hourly aggregates (default 9600h, 400
	// days).
	AggregateRetention time.Duration `yaml:"aggregateRetention"`
	// ExcerptRetention keeps response excerpts (default 168h, 7 days).
	ExcerptRetention time.Duration `yaml:"excerptRetention"`
	// MaxRequestsPerMinutePerCluster caps what all scenarios together may
	// make one cluster's probe send (default 600, §6.3).
	MaxRequestsPerMinutePerCluster int `yaml:"maxRequestsPerMinutePerCluster"`
	// MaxRequestsPerMinutePerScenario caps one scenario on one cluster
	// (default 120, decision 4).
	MaxRequestsPerMinutePerScenario int `yaml:"maxRequestsPerMinutePerScenario"`
	// ProbeOfflineAlertAfter: probe.offline fires after a probe has been
	// offline this long (default 5m). One probe.online follows when it
	// comes back.
	ProbeOfflineAlertAfter time.Duration `yaml:"probeOfflineAlertAfter"`
}

func (s *Synthetic) defaults() {
	dur := func(p *time.Duration, v time.Duration) {
		if *p == 0 {
			*p = v
		}
	}
	dur(&s.RunRetention, 720*time.Hour)
	dur(&s.AggregateRetention, 9600*time.Hour)
	dur(&s.ExcerptRetention, 168*time.Hour)
	dur(&s.ProbeOfflineAlertAfter, 5*time.Minute)
	if s.MaxRequestsPerMinutePerCluster == 0 {
		s.MaxRequestsPerMinutePerCluster = 600
	}
	if s.MaxRequestsPerMinutePerScenario == 0 {
		s.MaxRequestsPerMinutePerScenario = 120
	}
}

func (s *Synthetic) validate() []string {
	var errs []string
	for _, d := range []struct {
		name string
		v    time.Duration
	}{
		{"synthetic.runRetention", s.RunRetention}, {"synthetic.aggregateRetention", s.AggregateRetention},
		{"synthetic.excerptRetention", s.ExcerptRetention}, {"synthetic.probeOfflineAlertAfter", s.ProbeOfflineAlertAfter},
	} {
		if d.v < 0 {
			errs = append(errs, d.name+" must not be negative")
		}
	}
	if s.MaxRequestsPerMinutePerCluster < 0 {
		errs = append(errs, "synthetic.maxRequestsPerMinutePerCluster must not be negative")
	}
	if s.MaxRequestsPerMinutePerScenario < 0 {
		errs = append(errs, "synthetic.maxRequestsPerMinutePerScenario must not be negative")
	}
	return errs
}

// Queues configures the collection of Queues (SPEC §21.4,
// docs/design/queues-nats.md). Zero values take the defaults.
type Queues struct {
	// Interval: how often each NATS cluster is read (default 30s, 15s to
	// 5m). Each cluster has its own fixed offset within the interval.
	Interval time.Duration `yaml:"interval"`
	// SampleRetention keeps the samples of servers, streams and consumers
	// (default 336h, 14 days; whole days, at least 1).
	SampleRetention time.Duration `yaml:"sampleRetention"`
	// HourlyRetention keeps the hourly values (default 2160h, 90 days; at
	// least SampleRetention).
	HourlyRetention time.Duration `yaml:"hourlyRetention"`
	// MaxStreams, MaxConsumers, MaxAccounts and MaxConnections bound what
	// one collection of one NATS cluster keeps (defaults 5,000, 20,000,
	// 500 and 10,000; at most 50,000, 100,000, 1,000 and 50,000). What is
	// over is left out and the cluster says so.
	MaxStreams     int `yaml:"maxStreams"`
	MaxConsumers   int `yaml:"maxConsumers"`
	MaxAccounts    int `yaml:"maxAccounts"`
	MaxConnections int `yaml:"maxConnections"`
}

// Defaults and ceilings of the queues limits (the same as
// internal/queues/limits.go, which config cannot import).
const (
	QueuesDefaultMaxStreams     = 5000
	QueuesDefaultMaxConsumers   = 20000
	QueuesDefaultMaxAccounts    = 500
	QueuesDefaultMaxConnections = 10000
	QueuesCeilingStreams        = 50000
	QueuesCeilingConsumers      = 100000
	QueuesCeilingAccounts       = 1000
	QueuesCeilingConnections    = 50000
)

// Bounds of queues.interval.
const (
	QueuesMinInterval = 15 * time.Second
	QueuesMaxInterval = 5 * time.Minute
)

func (q *Queues) defaults() {
	if q.Interval == 0 {
		q.Interval = 30 * time.Second
	}
	if q.SampleRetention == 0 {
		q.SampleRetention = 336 * time.Hour
	}
	if q.HourlyRetention == 0 {
		q.HourlyRetention = 2160 * time.Hour
	}
	if q.MaxStreams == 0 {
		q.MaxStreams = QueuesDefaultMaxStreams
	}
	if q.MaxConsumers == 0 {
		q.MaxConsumers = QueuesDefaultMaxConsumers
	}
	if q.MaxAccounts == 0 {
		q.MaxAccounts = QueuesDefaultMaxAccounts
	}
	if q.MaxConnections == 0 {
		q.MaxConnections = QueuesDefaultMaxConnections
	}
}

func (q *Queues) validate() []string {
	var errs []string
	if q.Interval < QueuesMinInterval || q.Interval > QueuesMaxInterval {
		errs = append(errs, "queues.interval must be between 15s and 5m")
	}
	if q.SampleRetention < 24*time.Hour || q.SampleRetention%(24*time.Hour) != 0 {
		errs = append(errs, "queues.sampleRetention must be whole days (24h, 48h, ...), at least 24h")
	}
	if q.HourlyRetention < q.SampleRetention {
		errs = append(errs, "queues.hourlyRetention must be at least queues.sampleRetention")
	}
	for _, l := range []struct {
		key     string
		v, ceil int
	}{
		{"queues.maxStreams", q.MaxStreams, QueuesCeilingStreams},
		{"queues.maxConsumers", q.MaxConsumers, QueuesCeilingConsumers},
		{"queues.maxAccounts", q.MaxAccounts, QueuesCeilingAccounts},
		{"queues.maxConnections", q.MaxConnections, QueuesCeilingConnections},
	} {
		if l.v < 1 || l.v > l.ceil {
			errs = append(errs, fmt.Sprintf("%s must be between 1 and %d", l.key, l.ceil))
		}
	}
	return errs
}

// Metrics bounds the reads of each cluster's Prometheus (SPEC §23.4,
// docs/design/metrics-prometheus.md). Zero values take the defaults; each
// limit has a hard ceiling, and a value over it is refused at start.
type Metrics struct {
	// ExploreRole: the role Explore needs on a cluster: viewer, operator
	// (default) or admin. Metrics are treated as not sensitive by owner
	// decision; an install whose labels may be sensitive sets admin.
	ExploreRole string `yaml:"exploreRole"`
	// MaxRange: the longest range a query may cover (default 168h, 7 days;
	// at most 744h, 31 days).
	MaxRange time.Duration `yaml:"maxRange"`
	// DashboardMaxPoints and ExploreMaxPoints: points per series (defaults
	// 1,100 and 11,000; at most 11,000). A dashboard's step is raised to
	// stay under it; Explore refuses a smaller step.
	DashboardMaxPoints int `yaml:"dashboardMaxPoints"`
	ExploreMaxPoints   int `yaml:"exploreMaxPoints"`
	// DashboardMaxSeries and ExploreMaxSeries: series per answer (defaults
	// 500 and 2,000; at most 10,000). More is refused, never cut.
	DashboardMaxSeries int `yaml:"dashboardMaxSeries"`
	ExploreMaxSeries   int `yaml:"exploreMaxSeries"`
	// ExploreMaxSamples: how many samples (series × steps) an Explore query
	// may make the cluster's Prometheus hold, and all of a cluster's Explore
	// queries at once (default 2,000,000, sized for a Prometheus of 1 GiB;
	// at most 50,000,000, Prometheus's own default --query.max-samples).
	ExploreMaxSamples int64 `yaml:"exploreMaxSamples"`
	// MaxResponseBytes: the largest answer (default 16 MiB, at most 32
	// MiB, one cluster's share of the server's 128 MiB decoding budget, so
	// that an answer under it is never "busy" on an idle cluster). The
	// agent enforces it too, with 64 KiB to spare.
	MaxResponseBytes int64 `yaml:"maxResponseBytes"`
	// ExploreQueriesPerMinute: Explore queries per person a minute
	// (default 30, at most 120).
	ExploreQueriesPerMinute int `yaml:"exploreQueriesPerMinute"`
}

// Defaults and ceilings of the metrics limits.
const (
	MetricsDefaultMaxRange           = 7 * 24 * time.Hour
	MetricsCeilingMaxRange           = 31 * 24 * time.Hour
	MetricsDefaultDashboardMaxPoints = 1100
	MetricsDefaultExploreMaxPoints   = 11000
	MetricsCeilingMaxPoints          = 11000
	MetricsDefaultDashboardMaxSeries = 500
	MetricsDefaultExploreMaxSeries   = 2000
	MetricsCeilingMaxSeries          = 10000
	MetricsDefaultExploreMaxSamples  = 2_000_000
	MetricsCeilingExploreMaxSamples  = 50_000_000
	MetricsDefaultMaxResponseBytes   = 16 << 20
	MetricsCeilingMaxResponseBytes   = 32 << 20
	MetricsDefaultExplorePerMinute   = 30
	MetricsCeilingExplorePerMinute   = 120
)

func (m *Metrics) defaults() {
	if m.ExploreRole == "" {
		m.ExploreRole = "operator"
	}
	if m.MaxRange == 0 {
		m.MaxRange = MetricsDefaultMaxRange
	}
	if m.DashboardMaxPoints == 0 {
		m.DashboardMaxPoints = MetricsDefaultDashboardMaxPoints
	}
	if m.ExploreMaxPoints == 0 {
		m.ExploreMaxPoints = MetricsDefaultExploreMaxPoints
	}
	if m.DashboardMaxSeries == 0 {
		m.DashboardMaxSeries = MetricsDefaultDashboardMaxSeries
	}
	if m.ExploreMaxSeries == 0 {
		m.ExploreMaxSeries = MetricsDefaultExploreMaxSeries
	}
	if m.ExploreMaxSamples == 0 {
		m.ExploreMaxSamples = MetricsDefaultExploreMaxSamples
	}
	if m.MaxResponseBytes == 0 {
		m.MaxResponseBytes = MetricsDefaultMaxResponseBytes
	}
	if m.ExploreQueriesPerMinute == 0 {
		m.ExploreQueriesPerMinute = MetricsDefaultExplorePerMinute
	}
}

func (m *Metrics) validate() []string {
	var errs []string
	switch m.ExploreRole {
	case "viewer", "operator", "admin":
	default:
		errs = append(errs, "metrics.exploreRole must be viewer, operator or admin")
	}
	if m.MaxRange < time.Hour || m.MaxRange > MetricsCeilingMaxRange {
		errs = append(errs, "metrics.maxRange must be between 1h and 744h (31 days)")
	}
	for _, l := range []struct {
		key     string
		v, ceil int64
	}{
		{"metrics.dashboardMaxPoints", int64(m.DashboardMaxPoints), MetricsCeilingMaxPoints},
		{"metrics.exploreMaxPoints", int64(m.ExploreMaxPoints), MetricsCeilingMaxPoints},
		{"metrics.dashboardMaxSeries", int64(m.DashboardMaxSeries), MetricsCeilingMaxSeries},
		{"metrics.exploreMaxSeries", int64(m.ExploreMaxSeries), MetricsCeilingMaxSeries},
		{"metrics.exploreMaxSamples", m.ExploreMaxSamples, MetricsCeilingExploreMaxSamples},
		{"metrics.maxResponseBytes", m.MaxResponseBytes, MetricsCeilingMaxResponseBytes},
		{"metrics.exploreQueriesPerMinute", int64(m.ExploreQueriesPerMinute), MetricsCeilingExplorePerMinute},
	} {
		if l.v < 1 || l.v > l.ceil {
			errs = append(errs, fmt.Sprintf("%s must be between 1 and %d", l.key, l.ceil))
		}
	}
	if m.DashboardMaxPoints < 100 && m.DashboardMaxPoints > 0 {
		errs = append(errs, "metrics.dashboardMaxPoints must be at least 100")
	}
	if m.MaxResponseBytes > 0 && m.MaxResponseBytes < 1<<20 {
		errs = append(errs, "metrics.maxResponseBytes must be at least 1 MiB (1048576)")
	}
	return errs
}

// Clouds configures the collection of Clouds (SPEC §22.5). An admin's
// choice in Settings › Clouds (the settings row clouds_collection) is read
// over these defaults.
type Clouds struct {
	// InventoryInterval: how often each monitored subscription's
	// inventory is read (default 15m, 5m to 24h).
	InventoryInterval time.Duration `yaml:"inventoryInterval"`
	// MaxResources bounds the resources one subscription's run keeps
	// (default 50,000, at most 200,000).
	MaxResources int `yaml:"maxResources"`
	// InventoryRetention keeps inventory runs, deleted resources, risky
	// changes and gone subscriptions (default 2160h, 90 days; at least 24h).
	InventoryRetention time.Duration `yaml:"inventoryRetention"`
	// PostureInterval: how often each monitored subscription's posture is
	// read (Defender, Policy, Advisor, the Olympos rules; default 1h, 15m
	// to 24h).
	PostureInterval time.Duration `yaml:"postureInterval"`
	// ChangesInterval: how often the Activity Log and resource changes
	// are read for risky changes (default 15m, 5m to 24h).
	ChangesInterval time.Duration `yaml:"changesInterval"`
	// CostInterval: how often each monitored subscription's cost, forecast
	// and budgets are read (default 6h, 1h to 24h).
	CostInterval time.Duration `yaml:"costInterval"`
}

func (c *Clouds) defaults() {
	if c.InventoryInterval == 0 {
		c.InventoryInterval = 15 * time.Minute
	}
	if c.MaxResources == 0 {
		c.MaxResources = 50000
	}
	if c.InventoryRetention == 0 {
		c.InventoryRetention = 90 * 24 * time.Hour
	}
	if c.PostureInterval == 0 {
		c.PostureInterval = time.Hour
	}
	if c.ChangesInterval == 0 {
		c.ChangesInterval = 15 * time.Minute
	}
	if c.CostInterval == 0 {
		c.CostInterval = 6 * time.Hour
	}
}

func (c *Clouds) validate() []string {
	var errs []string
	if c.InventoryInterval < 5*time.Minute || c.InventoryInterval > 24*time.Hour {
		errs = append(errs, "clouds.inventoryInterval must be between 5m and 24h")
	}
	if c.MaxResources < 1000 || c.MaxResources > 200000 {
		errs = append(errs, "clouds.maxResources must be between 1000 and 200000")
	}
	if c.InventoryRetention < 24*time.Hour {
		errs = append(errs, "clouds.inventoryRetention must be at least 24h")
	}
	if c.PostureInterval < 15*time.Minute || c.PostureInterval > 24*time.Hour {
		errs = append(errs, "clouds.postureInterval must be between 15m and 24h")
	}
	if c.ChangesInterval < 5*time.Minute || c.ChangesInterval > 24*time.Hour {
		errs = append(errs, "clouds.changesInterval must be between 5m and 24h")
	}
	if c.CostInterval < time.Hour || c.CostInterval > 24*time.Hour {
		errs = append(errs, "clouds.costInterval must be between 1h and 24h")
	}
	return errs
}

// Load reads path (may be empty) and applies defaults and env overrides.
func Load(path string) (*Server, error) {
	c := &Server{}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var wrapper struct {
			Olympos *Server `yaml:"olympos"`
		}
		if err := yaml.Unmarshal(b, &wrapper); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if wrapper.Olympos != nil {
			c = wrapper.Olympos
		} else if err := yaml.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	}
	envOverride(&c.Database.DSN, "OLYMPOS_DATABASE_DSN")
	envOverride(&c.PublicURL, "OLYMPOS_PUBLIC_URL")
	envOverride(&c.Entra.ClientID, "OLYMPOS_ENTRA_CLIENT_ID")
	envOverride(&c.Entra.TenantID, "OLYMPOS_ENTRA_TENANT_ID")
	envOverride(&c.Auth.Mode, "OLYMPOS_AUTH_MODE")
	if os.Getenv("OLYMPOS_DEV_MODE") == "1" {
		c.DevMode = true
	}
	c.defaults()
	return c, c.Validate()
}

// Ingest configures the native-backup endpoint.
type Ingest struct {
	// URL is how ClickHouse reaches the endpoint (https://host:port). Set,
	// it turns the endpoint on (listener at listen.ingest) and names the
	// host of the internal-CA certificate; empty, there is no endpoint.
	URL string `yaml:"url"`
	// TLSCertFile/TLSKeyFile: optional externally issued server certificate,
	// reloaded on SIGHUP. When empty the internal CA issues one for the host
	// of URL.
	TLSCertFile string `yaml:"tlsCertFile"`
	TLSKeyFile  string `yaml:"tlsKeyFile"`
	// MaxRuns is how many native runs may hold an ingest session at once
	// (default 4).
	MaxRuns int `yaml:"maxRuns"`
	// MaxRunDuration ends a native run's session (default 6h).
	MaxRunDuration time.Duration `yaml:"maxRunDuration"`
	// MaxRunBytes is how many bytes one native run may write. 0 (default)
	// is automatic: the largest of twice the job's last full native run,
	// 1.5 times the size on disk of the run's databases, and 1 GiB.
	MaxRunBytes int64 `yaml:"maxRunBytes"`
	// SpillDir holds out-of-order upload parts until their turn, up to 1 GiB
	// per run. Default: the operating system's temporary directory.
	SpillDir string `yaml:"spillDir"`
}

// DefaultDSN: local PostgreSQL over the Unix socket, peer auth, database
// and role "olympos".
const DefaultDSN = "postgres:///olympos?host=/var/run/postgresql"

func envOverride(dst *string, key string) {
	if v := os.Getenv(key); v != "" {
		*dst = v
	}
}

func (c *Server) defaults() {
	def := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	def(&c.Listen.HTTP, ":8080")
	def(&c.Listen.Gateway, ":8443")
	def(&c.Listen.Metrics, ":9090")
	def(&c.Listen.Ingest, ":9444")
	def(&c.Auth.Mode, AuthLocal)
	c.Auth.Local.defaults()
	def(&c.Entra.AuthorityHost, "https://login.microsoftonline.com")
	def(&c.Entra.GraphURL, "https://graph.microsoft.com")
	def(&c.KeyVault.Provider, "azure")
	def(&c.KeyVault.KEKName, "olympos-kek")
	def(&c.KeyVault.HMACSecretName, "olympos-hmac")
	def(&c.KeyVault.ManifestKeyName, "olympos-manifest")
	def(&c.KeyVault.ReportSigningKeyName, "olympos-report-signing")
	if c.Reports.ArchiveRetentionYears == 0 {
		c.Reports.ArchiveRetentionYears = 7
	}
	if c.Reports.MaxDefinitions == 0 {
		c.Reports.MaxDefinitions = 200
	}
	if c.Reports.MaxDefinitionsPerOwner == 0 {
		c.Reports.MaxDefinitionsPerOwner = 25
	}
	def(&c.KeyVault.LocalDir, "/var/lib/olympos/localkv")
	if c.Database.DSNRef == "" {
		def(&c.Database.DSN, DefaultDSN)
	}
	def(&c.Backup.PgDumpDir, "/usr/lib/postgresql")
	def(&c.Backup.NFSRoot, "/var/lib/olympos/nfs")
	def(&c.Backup.ClickHouseClient, "clickhouse")
	if c.Backup.S3PartSizeMiB == 0 {
		c.Backup.S3PartSizeMiB = 32
	}
	def(&c.Audit.KubescapeBin, "kubescape")
	def(&c.Audit.KubescapeArtifacts, "/usr/share/olympos/kubescape-artifacts")
	def(&c.Audit.PolarisBin, "polaris")
	def(&c.Security.TrivyBin, "trivy")
	def(&c.Security.TrivyCacheDir, "/var/cache/trivy")
	def(&c.Reports.TypstBin, "typst")
	if c.Backup.GlobalConcurrency == 0 {
		c.Backup.GlobalConcurrency = 4
	}
	if c.Backup.PerClusterConcurrency == 0 {
		c.Backup.PerClusterConcurrency = 2
	}
	if c.Ingest.MaxRuns == 0 {
		c.Ingest.MaxRuns = 4
	}
	if c.Ingest.MaxRunDuration == 0 {
		c.Ingest.MaxRunDuration = 6 * time.Hour
	}
	if c.ChangeRequests.TTL == 0 {
		c.ChangeRequests.TTL = 72 * time.Hour
	}
	if c.Security.SystemNamespaces == nil {
		c.Security.SystemNamespaces = []string{"kube-system", "kube-public", "kube-node-lease", "olympos-system", "olympos-bench"}
	}
	c.Synthetic.defaults()
	c.Queues.defaults()
	c.Metrics.defaults()
	c.Clouds.defaults()
	if c.RestoreTests.StartWindow == 0 {
		c.RestoreTests.StartWindow = 2 * time.Hour
	}
	if c.RestoreTests.PerRunner == 0 {
		c.RestoreTests.PerRunner = 1
	}
	if c.RestoreRunners.OfflineAlertAfter == 0 {
		c.RestoreRunners.OfflineAlertAfter = 5 * time.Minute
	}
}

// ProxyHops is listen.trustedProxyHops. By default one proxy or ingress is
// in front, and none when the server terminates TLS itself.
func (c *Server) ProxyHops() int {
	if c.Listen.TrustedProxyHops != nil {
		return *c.Listen.TrustedProxyHops
	}
	if c.Listen.TLSCertFile != "" {
		return 0
	}
	return 1
}

// Validate checks required settings.
func (c *Server) Validate() error {
	var errs []string
	if (c.Listen.TLSCertFile == "") != (c.Listen.TLSKeyFile == "") {
		errs = append(errs, "listen.tlsCertFile and listen.tlsKeyFile must be set together")
	}
	if n := c.Listen.TrustedProxyHops; n != nil && (*n < 0 || *n > 10) {
		errs = append(errs, "listen.trustedProxyHops must be between 0 and 10")
	}
	if (c.Gateway.TLSCertFile == "") != (c.Gateway.TLSKeyFile == "") {
		errs = append(errs, "gateway.tlsCertFile and gateway.tlsKeyFile must be set together")
	}
	if (c.Ingest.TLSCertFile == "") != (c.Ingest.TLSKeyFile == "") {
		errs = append(errs, "ingest.tlsCertFile and ingest.tlsKeyFile must be set together")
	}
	if c.Ingest.MaxRuns < 0 {
		errs = append(errs, "ingest.maxRuns must be positive")
	}
	if n := c.Reports.ArchiveRetentionYears; n < 1 || n > 100 {
		errs = append(errs, "reports.archiveRetentionYears must be between 1 and 100")
	}
	if c.Reports.MaxDefinitions < 1 || c.Reports.MaxDefinitionsPerOwner < 1 || c.Reports.MaxDefinitionsPerOwner > c.Reports.MaxDefinitions {
		errs = append(errs, "reports.maxDefinitions and reports.maxDefinitionsPerOwner must be positive, the second at most the first")
	}
	if c.RestoreTests.StartWindow < 0 {
		errs = append(errs, "restoreTests.startWindow must be positive")
	}
	if c.RestoreTests.PerRunner < 0 {
		errs = append(errs, "restoreTests.perRunner must be positive")
	}
	if c.RestoreRunners.OfflineAlertAfter < 0 {
		errs = append(errs, "restoreRunners.offlineAlertAfter must not be negative")
	}
	if c.Ingest.MaxRunDuration < 0 {
		errs = append(errs, "ingest.maxRunDuration must be positive")
	}
	if c.Ingest.MaxRunBytes < 0 {
		errs = append(errs, "ingest.maxRunBytes must be 0 (automatic) or positive")
	}
	if c.IngestEnabled() {
		u, err := url.Parse(c.Ingest.URL)
		switch {
		case err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http"):
			errs = append(errs, "ingest.url must be an absolute https (or http) URL with a host")
		case (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil:
			errs = append(errs, "ingest.url must be only scheme, host and port, with no path or query")
		case u.Scheme == "http" && !c.DevMode:
			errs = append(errs, "ingest.url must be https unless devMode is on")
		case u.Scheme == "http" && c.Ingest.TLSCertFile != "":
			errs = append(errs, "ingest.tlsCertFile needs an https ingest.url")
		}
		if c.Listen.Ingest == "" {
			errs = append(errs, "listen.ingest must not be empty while ingest.url is set")
		}
		if c.Experimental.MultiReplica {
			// A run's session, and its secret, live in the one process
			// that opened it.
			errs = append(errs, "ingest.url cannot be set while experimental.multiReplica is true: ingest sessions live in one server process")
		}
	}
	if c.DevMode && !devbuild.Enabled {
		errs = append(errs, "devMode is only available in development builds (go build -tags dev); release binaries have no dev login and no local key vault")
	}
	if c.PublicURL == "" {
		errs = append(errs, "publicURL is required")
	} else if u, err := url.Parse(c.PublicURL); err != nil || u.Host == "" {
		errs = append(errs, "publicURL must be an absolute URL")
	} else if u.Scheme != "https" && !c.DevMode {
		errs = append(errs, "publicURL must be https (set devMode for local http)")
	}
	if c.AgentGatewayURL == "" {
		errs = append(errs, "agentGatewayURL is required")
	}
	switch c.Auth.Mode {
	case AuthLocal:
	case AuthEntra:
		if (c.Entra.TenantID == "" || c.Entra.ClientID == "") && !c.DevMode {
			errs = append(errs, "entra.tenantID and entra.clientID are required with auth.mode: entra")
		}
	default:
		errs = append(errs, fmt.Sprintf("auth.mode must be local or entra, not %q", c.Auth.Mode))
	}
	if c.KeyVault.Provider == "local" && !c.DevMode {
		errs = append(errs, "keyVault.provider=local is only allowed with devMode")
	}
	if c.KeyVault.Provider == "azure" && c.KeyVault.Name == "" {
		errs = append(errs, "keyVault.name is required")
	}
	if c.Backup.S3PartSizeMiB < 5 || c.Backup.S3PartSizeMiB > 5120 {
		errs = append(errs, "backup.s3PartSizeMiB must be between 5 and 5120")
	}
	if c.Database.DSN != "" && c.Database.DSNRef != "" {
		errs = append(errs, "set database.dsn or database.dsnRef, not both")
	}
	errs = append(errs, c.Synthetic.validate()...)
	errs = append(errs, c.Queues.validate()...)
	errs = append(errs, c.Metrics.validate()...)
	errs = append(errs, c.Clouds.validate()...)
	if c.Auth.Mode == AuthLocal {
		errs = append(errs, c.Auth.Local.validate()...)
	}
	if len(errs) > 0 {
		return errors.New("invalid config: " + strings.Join(errs, "; "))
	}
	return nil
}

// GatewayHost returns the host part of agentGatewayURL.
func (c *Server) GatewayHost() string {
	h := c.AgentGatewayURL
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return strings.Trim(h, "[]")
}

// IngestEnabled reports whether the ingest endpoint of native ClickHouse
// backups is on: it is, when ingest.url is set.
func (c *Server) IngestEnabled() bool { return c.Ingest.URL != "" }

// IngestTLS reports whether the endpoint is served over HTTPS (an http
// ingest.url serves plain HTTP: lab use inside a trusted network).
func (c *Server) IngestTLS() bool { return !strings.HasPrefix(c.Ingest.URL, "http://") }

// IngestHost returns the host part of ingest.url, without port or brackets.
func (c *Server) IngestHost() string {
	u, err := url.Parse(c.Ingest.URL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// RefRule allows Key Vault references matching Ref (glob on
// <vault>/<secret>) for clusters matching Scope (label selector; "" = all).
type RefRule struct {
	Ref   string `yaml:"ref"`
	Scope string `yaml:"scope"`
}
