package config

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Warewave-Technology/olympos/internal/devbuild"
)

func TestSyntheticDefaults(t *testing.T) {
	c := &Server{}
	c.defaults()
	want := Synthetic{
		RunRetention: 720 * time.Hour, AggregateRetention: 9600 * time.Hour, ExcerptRetention: 168 * time.Hour,
		MaxRequestsPerMinutePerCluster: 600, MaxRequestsPerMinutePerScenario: 120, ProbeOfflineAlertAfter: 5 * time.Minute,
	}
	if c.Synthetic != want {
		t.Fatalf("defaults %+v, want %+v", c.Synthetic, want)
	}
}

func TestSyntheticYAML(t *testing.T) {
	c := &Server{}
	if err := yaml.Unmarshal([]byte("synthetic:\n  probeOfflineAlertAfter: 10m\n  maxRequestsPerMinutePerCluster: 900\n"), c); err != nil {
		t.Fatal(err)
	}
	c.defaults()
	if c.Synthetic.ProbeOfflineAlertAfter != 10*time.Minute || c.Synthetic.MaxRequestsPerMinutePerCluster != 900 ||
		c.Synthetic.MaxRequestsPerMinutePerScenario != 120 {
		t.Fatalf("parsed %+v", c.Synthetic)
	}
	neg := Synthetic{RunRetention: -time.Hour, MaxRequestsPerMinutePerScenario: -1}
	neg.defaults()
	if errs := neg.validate(); len(errs) != 2 {
		t.Fatalf("negative values: %v", errs)
	}
}

func TestQueuesConfig(t *testing.T) {
	c := &Server{}
	c.defaults()
	if want := (Queues{Interval: 30 * time.Second, SampleRetention: 336 * time.Hour, HourlyRetention: 2160 * time.Hour,
		MaxStreams: 5000, MaxConsumers: 20000, MaxAccounts: 500, MaxConnections: 10000}); c.Queues != want {
		t.Fatalf("defaults %+v, want %+v", c.Queues, want)
	}
	if errs := c.Queues.validate(); len(errs) != 0 {
		t.Fatalf("defaults invalid: %v", errs)
	}
	c = &Server{}
	if err := yaml.Unmarshal([]byte("queues:\n  interval: 1m\n  sampleRetention: 168h\n"), c); err != nil {
		t.Fatal(err)
	}
	c.defaults()
	if c.Queues.Interval != time.Minute || c.Queues.SampleRetention != 168*time.Hour || c.Queues.HourlyRetention != 2160*time.Hour {
		t.Fatalf("parsed %+v", c.Queues)
	}
	for _, tc := range []struct {
		q    Queues
		want string
	}{
		{Queues{Interval: 10 * time.Second}, "queues.interval"},
		{Queues{Interval: 6 * time.Minute}, "queues.interval"},
		{Queues{SampleRetention: 36 * time.Hour}, "queues.sampleRetention"},
		{Queues{SampleRetention: time.Hour}, "queues.sampleRetention"},
		{Queues{SampleRetention: 720 * time.Hour, HourlyRetention: 336 * time.Hour}, "queues.hourlyRetention"},
		{Queues{MaxStreams: -1}, "queues.maxStreams"},
		{Queues{MaxStreams: 50001}, "queues.maxStreams"},
		{Queues{MaxConsumers: 100001}, "queues.maxConsumers"},
		{Queues{MaxAccounts: 1001}, "queues.maxAccounts"},
		{Queues{MaxConnections: 50001}, "queues.maxConnections"},
	} {
		q := tc.q
		q.defaults()
		errs := q.validate()
		if len(errs) != 1 || !strings.HasPrefix(errs[0], tc.want) {
			t.Errorf("%+v: %v", tc.q, errs)
		}
	}
	q := Queues{Interval: 15 * time.Second}
	q.defaults()
	if errs := q.validate(); len(errs) != 0 {
		t.Fatalf("15s: %v", errs)
	}
}

func TestMetricsConfig(t *testing.T) {
	c := &Server{}
	c.defaults()
	if want := (Metrics{ExploreRole: "operator", MaxRange: 168 * time.Hour, DashboardMaxPoints: 1100, ExploreMaxPoints: 11000,
		DashboardMaxSeries: 500, ExploreMaxSeries: 2000, ExploreMaxSamples: 2_000_000, MaxResponseBytes: 16 << 20, ExploreQueriesPerMinute: 30}); c.Metrics != want {
		t.Fatalf("defaults %+v, want %+v", c.Metrics, want)
	}
	if errs := c.Metrics.validate(); len(errs) != 0 {
		t.Fatalf("defaults invalid: %v", errs)
	}
	for _, tc := range []struct {
		m    Metrics
		want string
	}{
		{Metrics{ExploreRole: "vault-maker"}, "metrics.exploreRole"},
		{Metrics{MaxRange: 745 * time.Hour}, "metrics.maxRange"},
		{Metrics{MaxRange: time.Minute}, "metrics.maxRange"},
		{Metrics{DashboardMaxPoints: 11001}, "metrics.dashboardMaxPoints"},
		{Metrics{DashboardMaxPoints: 50}, "metrics.dashboardMaxPoints"},
		{Metrics{ExploreMaxPoints: 20000}, "metrics.exploreMaxPoints"},
		{Metrics{DashboardMaxSeries: 10001}, "metrics.dashboardMaxSeries"},
		{Metrics{ExploreMaxSeries: -1}, "metrics.exploreMaxSeries"},
		{Metrics{ExploreMaxSamples: 50_000_001}, "metrics.exploreMaxSamples"},
		{Metrics{MaxResponseBytes: 32<<20 + 1}, "metrics.maxResponseBytes"}, // over one cluster's decoding share (review v0.11, finding 5)
		{Metrics{MaxResponseBytes: 1000}, "metrics.maxResponseBytes"},
		{Metrics{ExploreQueriesPerMinute: 121}, "metrics.exploreQueriesPerMinute"},
	} {
		m := tc.m
		m.defaults()
		errs := m.validate()
		if len(errs) != 1 || !strings.HasPrefix(errs[0], tc.want) {
			t.Errorf("%+v: %v", tc.m, errs)
		}
	}
	m := Metrics{ExploreRole: "viewer", MaxRange: 744 * time.Hour, MaxResponseBytes: 32 << 20, ExploreMaxSeries: 10000, ExploreMaxSamples: 50_000_000}
	m.defaults()
	if errs := m.validate(); len(errs) != 0 {
		t.Fatalf("at the ceilings: %v", errs)
	}
}

func TestRestoreRunnersConfig(t *testing.T) {
	c := &Server{}
	c.defaults()
	if c.RestoreRunners.OfflineAlertAfter != 5*time.Minute {
		t.Fatalf("restoreRunners.offlineAlertAfter default %s", c.RestoreRunners.OfflineAlertAfter)
	}
	c = &Server{}
	if err := yaml.Unmarshal([]byte("restoreRunners:\n  offlineAlertAfter: 15m\n"), c); err != nil {
		t.Fatal(err)
	}
	c.defaults()
	if c.RestoreRunners.OfflineAlertAfter != 15*time.Minute {
		t.Fatalf("parsed %s", c.RestoreRunners.OfflineAlertAfter)
	}
	c.RestoreRunners.OfflineAlertAfter = -time.Minute
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "restoreRunners.offlineAlertAfter") {
		t.Fatalf("negative: %v", err)
	}
}

func TestIngestDefaults(t *testing.T) {
	c := &Server{}
	c.defaults()
	if c.Listen.Ingest != ":9444" || c.Ingest.MaxRuns != 4 || c.Ingest.MaxRunDuration != 6*time.Hour {
		t.Fatalf("ingest defaults: listen %q, %+v", c.Listen.Ingest, c.Ingest)
	}
	if c.KeyVault.ManifestKeyName != "olympos-manifest" {
		t.Fatalf("manifestKeyName %q", c.KeyVault.ManifestKeyName)
	}
	if c.KeyVault.ReportSigningKeyName != "olympos-report-signing" || c.Reports.ArchiveRetentionYears != 7 {
		t.Fatalf("report signing defaults %q %d", c.KeyVault.ReportSigningKeyName, c.Reports.ArchiveRetentionYears)
	}
	if c.Reports.MaxDefinitions != 200 || c.Reports.MaxDefinitionsPerOwner != 25 {
		t.Fatalf("report definition limits %d %d", c.Reports.MaxDefinitions, c.Reports.MaxDefinitionsPerOwner)
	}
	if c.Ingest.MaxRunBytes != 0 {
		t.Fatalf("maxRunBytes defaults to 0 (automatic), got %d", c.Ingest.MaxRunBytes)
	}
	if c.Ingest.SpillDir != "" {
		t.Fatalf("spillDir defaults to the OS temp dir (empty), got %q", c.Ingest.SpillDir)
	}
}

func TestIngestYAML(t *testing.T) {
	c := &Server{}
	doc := "listen:\n  ingest: \":9555\"\ningest:\n  url: https://olympos-ingest.example:9555\n  maxRuns: 8\n  maxRunDuration: 12h\n  maxRunBytes: 536870912000\n  spillDir: /spill\n  tlsCertFile: /c.crt\n  tlsKeyFile: /c.key\n"
	if err := yaml.Unmarshal([]byte(doc), c); err != nil {
		t.Fatal(err)
	}
	c.defaults()
	want := Ingest{URL: "https://olympos-ingest.example:9555", TLSCertFile: "/c.crt", TLSKeyFile: "/c.key",
		MaxRuns: 8, MaxRunDuration: 12 * time.Hour, MaxRunBytes: 500 << 30, SpillDir: "/spill"}
	if c.Listen.Ingest != ":9555" || c.Ingest != want {
		t.Fatalf("got %q %+v", c.Listen.Ingest, c.Ingest)
	}
}

// validServer returns a Server that passes Validate (no dev mode, so the test
// runs in release builds too).
func validServer() *Server {
	c := &Server{PublicURL: "https://olympos.example", AgentGatewayURL: "gw.example:8443"}
	c.Entra.TenantID, c.Entra.ClientID, c.KeyVault.Name = "tenant", "client", "kv"
	c.defaults()
	return c
}

// The endpoint is on only when ingest.url is set: without it there is no
// listener and no error; with it the URL must be valid.
func TestIngestOnlyWithURL(t *testing.T) {
	c := validServer()
	if c.IngestEnabled() || c.Validate() != nil {
		t.Fatalf("no ingest.url: the endpoint is off without an error: %v", c.Validate())
	}
	c.Ingest.URL = "https://olympos-ingest.example:9444"
	if !c.IngestEnabled() || !c.IngestTLS() {
		t.Fatal("ingest.url set: the endpoint is on, over TLS")
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("with ingest.url: %v", err)
	}
	// Plain HTTP is for development only.
	c.Ingest.URL = "http://olympos-ingest.example:9444"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ingest.url must be https unless devMode is on") {
		t.Fatalf("http ingest.url without devMode: %v", err)
	}
	if !c.IngestEnabled() || c.IngestTLS() {
		t.Fatal("an http ingest.url is plain HTTP")
	}
	if devbuild.Enabled {
		c.DevMode = true
		if err := c.Validate(); err != nil {
			t.Fatalf("http ingest.url with devMode: %v", err)
		}
	}
}

func TestIngestValidation(t *testing.T) {
	const ok = "https://olympos-ingest.example:9444"
	for name, mod := range map[string]func(*Server){
		"cert without key":            func(c *Server) { c.Ingest.TLSCertFile = "/c.crt" },
		"no scheme":                   func(c *Server) { c.Ingest.URL = "olympos-ingest.example:9444" },
		"other scheme":                func(c *Server) { c.Ingest.URL = "ftp://olympos-ingest.example" },
		"no host":                     func(c *Server) { c.Ingest.URL = "https://" },
		"path":                        func(c *Server) { c.Ingest.URL = ok + "/s3" },
		"query":                       func(c *Server) { c.Ingest.URL = ok + "?a=b" },
		"empty listener":              func(c *Server) { c.Listen.Ingest = "" },
		"negative maxRuns":            func(c *Server) { c.Ingest.MaxRuns = -1 },
		"negative maxRunTime":         func(c *Server) { c.Ingest.MaxRunDuration = -time.Hour },
		"negative maxRunBytes":        func(c *Server) { c.Ingest.MaxRunBytes = -1 },
		"negative report definitions": func(c *Server) { c.Reports.MaxDefinitions = -1 },
		"more per owner than in all":  func(c *Server) { c.Reports.MaxDefinitions, c.Reports.MaxDefinitionsPerOwner = 10, 20 },
	} {
		c := validServer()
		c.Ingest.URL = ok
		mod(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: want a validation error", name)
		}
	}
	if devbuild.Enabled {
		c := validServer()
		c.DevMode, c.Ingest.URL, c.Ingest.TLSCertFile, c.Ingest.TLSKeyFile = true, "http://h:9444", "/c", "/k"
		if err := c.Validate(); err == nil {
			t.Error("certificate files with an http ingest.url: want a validation error")
		}
	}
	// A trailing slash is fine, and with the endpoint off nothing else is checked.
	c := validServer()
	c.Ingest.URL = ok + "/"
	if err := c.Validate(); err != nil {
		t.Errorf("trailing slash: %v", err)
	}
	c = validServer()
	c.Listen.Ingest = ""
	if err := c.Validate(); err != nil {
		t.Errorf("endpoint off: an empty listen.ingest is not checked: %v", err)
	}
}

// Ingest sessions live in one server process, so the endpoint is refused
// with more than one replica.
func TestIngestNotWithMultiReplica(t *testing.T) {
	c := validServer()
	c.Experimental.MultiReplica = true
	if err := c.Validate(); err != nil {
		t.Fatalf("multiReplica without ingest.url: %v", err)
	}
	c.Ingest.URL = "https://olympos-ingest.example:9444"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ingest.url cannot be set while experimental.multiReplica is true") {
		t.Fatalf("multiReplica with ingest.url: %v", err)
	}
}

func TestIngestHost(t *testing.T) {
	for url, want := range map[string]string{
		"https://olympos-ingest.example:9444": "olympos-ingest.example",
		"https://olympos-ingest.example":      "olympos-ingest.example",
		"https://[fd00::1]:9444/":             "fd00::1",
		"https://10.0.0.5:9444":               "10.0.0.5",
	} {
		c := &Server{}
		c.Ingest.URL = url
		if got := c.IngestHost(); got != want {
			t.Errorf("%s: %q, want %q", url, got, want)
		}
	}
}

// auth.mode defaults to local (owner decision, v0.5); entra needs the tenant
// and client IDs, local does not; any other value refuses to start.
func TestAuthMode(t *testing.T) {
	c := &Server{PublicURL: "https://olympos.example", AgentGatewayURL: "gw.example:8443"}
	c.KeyVault.Name = "kv"
	c.defaults()
	if c.Auth.Mode != AuthLocal {
		t.Fatalf("default mode %q, want local", c.Auth.Mode)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("local mode needs no Entra settings: %v", err)
	}
	if c.EntraIgnored() {
		t.Fatal("no Entra settings: nothing is ignored")
	}
	c.Auth.Mode = AuthEntra
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "entra.tenantID and entra.clientID are required with auth.mode: entra") {
		t.Fatalf("entra mode without tenant: %v", err)
	}
	c.Entra.TenantID, c.Entra.ClientID = "tenant", "client"
	if err := c.Validate(); err != nil {
		t.Fatalf("entra mode with tenant and client: %v", err)
	}
	if c.EntraIgnored() {
		t.Fatal("entra mode: the Entra settings are used")
	}
	for _, m := range []string{"Local", "oidc", "both"} {
		c.Auth.Mode = m
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "auth.mode must be local or entra") {
			t.Fatalf("mode %q: %v", m, err)
		}
	}
}

// An Entra install upgraded to v0.5 without auth.mode is in local mode; the
// server and check-config warn about it (local-auth decision 7).
func TestEntraIgnoredInLocalMode(t *testing.T) {
	for _, doc := range []string{
		"entra:\n  tenantID: t\n  clientID: c\n",
		"entra:\n  clientID: c\n",
		"bootstrapAdmins: [9a2f]\n",
	} {
		c := &Server{}
		if err := yaml.Unmarshal([]byte(doc), c); err != nil {
			t.Fatal(err)
		}
		c.defaults()
		if !c.EntraIgnored() {
			t.Fatalf("%q in local mode: want the warning", doc)
		}
	}
	c := &Server{}
	if err := yaml.Unmarshal([]byte("auth:\n  mode: entra\nentra:\n  tenantID: t\n"), c); err != nil {
		t.Fatal(err)
	}
	c.defaults()
	if c.Auth.Mode != AuthEntra || c.EntraIgnored() {
		t.Fatalf("explicit entra mode: %+v", c.Auth)
	}
}

func TestLocalAuthSettings(t *testing.T) {
	c := validServer()
	if l := c.Auth.Local; l.SessionAbsolute.D() != 8*time.Hour || l.SessionIdle.D() != 30*time.Minute ||
		l.InactivityStale.D() != 90*24*time.Hour || l.InviteTTL.D() != 24*time.Hour || l.MaxConcurrentHashes != 4 {
		t.Fatalf("defaults %+v", l)
	}
	c = &Server{}
	if err := yaml.Unmarshal([]byte("auth:\n  local:\n    inactivityStale: 30d\n    sessionIdle: 15m\n"), c); err != nil {
		t.Fatal(err)
	}
	c.defaults()
	if c.Auth.Local.InactivityStale.D() != 30*24*time.Hour || c.Auth.Local.SessionIdle.D() != 15*time.Minute {
		t.Fatalf("parsed %+v", c.Auth.Local)
	}
	for _, bad := range []string{"x d", "1.5d", "-1d", "d"} {
		if err := yaml.Unmarshal([]byte("auth:\n  local:\n    inviteTTL: \""+bad+"\"\n"), &Server{}); err == nil {
			t.Errorf("%q must not parse", bad)
		}
	}
	v := validServer()
	v.Auth.Local.BreachCheck = "hibp"
	v.Auth.Local.SessionIdle = v.Auth.Local.SessionAbsolute + 1
	if err := v.Validate(); err == nil || !strings.Contains(err.Error(), "breachCheck is not available") || !strings.Contains(err.Error(), "sessionIdle") {
		t.Fatalf("validate: %v", err)
	}
}

// Review v0.5 #6: one proxy in front by default, none when the server
// terminates TLS itself; an explicit value wins.
func TestTrustedProxyHops(t *testing.T) {
	for _, c := range []struct {
		yaml string
		want int
	}{
		{"listen: {}\n", 1},
		{"listen: {tlsCertFile: /c, tlsKeyFile: /k}\n", 0},
		{"listen: {trustedProxyHops: 0}\n", 0},
		{"listen: {trustedProxyHops: 2, tlsCertFile: /c, tlsKeyFile: /k}\n", 2},
	} {
		s := &Server{}
		if err := yaml.Unmarshal([]byte(c.yaml), s); err != nil {
			t.Fatal(err)
		}
		if got := s.ProxyHops(); got != c.want {
			t.Fatalf("%q: %d hops, want %d", c.yaml, got, c.want)
		}
	}
	for _, n := range []int{-1, 11} {
		s := &Server{}
		s.Listen.TrustedProxyHops = &n
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "listen.trustedProxyHops") {
			t.Fatalf("%d hops: %v", n, err)
		}
	}
}

func TestRestoreTestsConfig(t *testing.T) {
	c := &Server{}
	c.defaults()
	if c.RestoreTests.StartWindow != 2*time.Hour || c.RestoreTests.PerRunner != 1 {
		t.Fatalf("restoreTests defaults: %+v", c.RestoreTests)
	}
	c = &Server{}
	if err := yaml.Unmarshal([]byte("restoreTests:\n  startWindow: 30m\n  perRunner: 3\n"), c); err != nil {
		t.Fatal(err)
	}
	c.defaults()
	if c.RestoreTests.StartWindow != 30*time.Minute || c.RestoreTests.PerRunner != 3 {
		t.Fatalf("parsed %+v", c.RestoreTests)
	}
	for key, set := range map[string]func(*Server){
		"restoreTests.startWindow": func(c *Server) { c.RestoreTests.StartWindow = -time.Minute },
		"restoreTests.perRunner":   func(c *Server) { c.RestoreTests.PerRunner = -1 },
	} {
		c := &Server{}
		c.defaults()
		set(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), key+" must be positive") {
			t.Errorf("%s negative: %v", key, err)
		}
	}
}
