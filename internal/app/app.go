// Package app wires the olympos-server process: config, Key Vault, DB, CA,
// gateway, API modules and background workers. Modules added in later
// milestones register themselves in modules.go.
package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/explore"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/inventory"
	"github.com/Warewave-Technology/olympos/internal/localauth"
	"github.com/Warewave-Technology/olympos/internal/metrics"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/restore"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/targettls"
	"github.com/Warewave-Technology/olympos/web"
)

// Deps are shared by every module.
type Deps struct {
	Cfg       *config.Server
	Log       *slog.Logger
	DB        *store.DB
	KV        secrets.KeyVault
	Envelope  *secrets.Envelope
	HMAC      *secrets.Fingerprinter
	CA        *pki.CA
	Gateway   *gateway.Gateway
	Inventory *inventory.Service
	Cred      azcore.TokenCredential // nil in devMode without Azure
	SelfDB    SelfDB
	// Ingest holds the sessions of native ClickHouse runs; nil without
	// ingest.url (the endpoint is off).
	Ingest *ingest.Registry
	// InstanceID names this server process: its server_instances row, and
	// the restore runner streams it holds (restore_runners.stream_replica).
	InstanceID uuid.UUID

	// Shared by modules, made at first use (shared.go).
	slackSink *notify.SlackSink
	handlers  map[string]notify.Handler
	mail      *email.Service
	runEvents *restore.RunEvents
}

// Worker is a background loop started with the server.
type Worker func(ctx context.Context)

// Wiring is what a module contributes.
type Wiring struct {
	Modules []server.Module
	Workers []Worker
	// Attention adds items to the Needs-attention strip of the dashboard,
	// for the subject asking (inventory.API.MoreAttention). Optional.
	Attention func(ctx context.Context, s *authz.Subject) ([]inventory.AttentionItem, error)
}

// moduleFactories are registered by modules.go (one per milestone module).
var moduleFactories []func(d *Deps) (Wiring, error)

// Register adds a module factory. Call from init() in modules.go.
func Register(f func(d *Deps) (Wiring, error)) { moduleFactories = append(moduleFactories, f) }

// NewLogger returns the JSON logger with the redaction layer.
func NewLogger(level slog.Level) *slog.Logger {
	return slog.New(secrets.NewRedactingHandler(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})))
}

// SelfDB is the login of Olympos' own database, for the olympos-self backup.
type SelfDB struct {
	DSN, Password string
}

// openDatabase resolves the DSN (dsnRef via Key Vault) and the password
// file and connects, waiting up to wait for the database (bundled
// PostgreSQL, a host booting).
func (d *Deps) openDatabase(ctx context.Context, wait time.Duration) error {
	cfg := d.Cfg
	dsn := cfg.Database.DSN
	if cfg.Database.DSNRef != "" {
		b, err := secrets.Resolve(ctx, d.KV, cfg.Database.DSNRef)
		if err != nil {
			return fmt.Errorf("resolve database dsn: %w", err)
		}
		dsn = strings.TrimSpace(string(b))
		secrets.Zero(b)
	}
	var dbPassword string
	if cfg.Database.PasswordFile != "" {
		b, err := os.ReadFile(cfg.Database.PasswordFile)
		if err != nil {
			return fmt.Errorf("read database.passwordFile: %w", err)
		}
		dbPassword = strings.TrimSpace(string(b))
	}
	deadline := time.Now().Add(wait)
	var err error
	for pause := time.Second; ; pause = min(2*pause, 10*time.Second) {
		d.DB, err = store.OpenWithPassword(ctx, dsn, dbPassword)
		if err == nil || ctx.Err() != nil || time.Now().Add(pause).After(deadline) {
			break
		}
		d.Log.Warn("database not reachable yet, retrying", "err", err, "in", pause.String())
		time.Sleep(pause)
	}
	// The self-backup (olympos-self) dumps this database with the same login.
	d.SelfDB = SelfDB{DSN: dsn, Password: dbPassword}
	return err
}

// Migrate applies pending migrations and exits (olympos-server migrate).
// Downgrades are refused.
func Migrate(cfgPath string) error {
	log := NewLogger(slog.LevelInfo)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	d := &Deps{Cfg: cfg, Log: log}
	if err := d.initKeyVault(); err != nil {
		return err
	}
	if err := d.openDatabase(ctx, 30*time.Second); err != nil {
		return err
	}
	defer d.DB.Close()
	if err := store.Migrate(ctx, d.DB); err != nil {
		return err
	}
	v, err := store.SchemaVersion(ctx, d.DB)
	if err != nil {
		return err
	}
	fmt.Printf("database schema at version %d\n", v)
	return nil
}

// CheckConfig validates the configuration and the files it points to; with
// db it also connects to the database (olympos-server check-config).
func CheckConfig(cfgPath string, db bool) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	var problems []string
	for what, f := range map[string]string{"listen.tlsCertFile": cfg.Listen.TLSCertFile, "listen.tlsKeyFile": cfg.Listen.TLSKeyFile,
		"gateway.tlsCertFile": cfg.Gateway.TLSCertFile, "gateway.tlsKeyFile": cfg.Gateway.TLSKeyFile,
		"ingest.tlsCertFile": cfg.Ingest.TLSCertFile, "ingest.tlsKeyFile": cfg.Ingest.TLSKeyFile,
		"database.passwordFile": cfg.Database.PasswordFile, "targetTLS.caBundleFile": cfg.TargetTLS.CABundleFile} {
		if f == "" {
			continue
		}
		if _, err := os.Stat(f); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", what, err))
		}
	}
	if cfg.Listen.TLSCertFile != "" && len(problems) == 0 {
		if _, err := tls.LoadX509KeyPair(cfg.Listen.TLSCertFile, cfg.Listen.TLSKeyFile); err != nil {
			problems = append(problems, "listen TLS key pair: "+err.Error())
		}
	}
	for what, bin := range map[string]string{"audit.kubescapeBin": cfg.Audit.KubescapeBin, "audit.polarisBin": cfg.Audit.PolarisBin, "security.trivyBin": cfg.Security.TrivyBin} {
		if _, err := exec.LookPath(bin); err != nil {
			problems = append(problems, fmt.Sprintf("%s (%s): %v", what, bin, err))
		}
	}
	if cfg.EntraIgnored() {
		fmt.Fprintln(os.Stderr, "WARNING: "+config.EntraIgnoredWarning)
	}
	// Not a problem: without the client the server starts and ClickHouse
	// restores fail with a clear message.
	if _, err := exec.LookPath(cfg.Backup.ClickHouseClient); err != nil {
		fmt.Fprintf(os.Stderr, "warning: backup.clickhouseClient (%s): %v; restores of ClickHouse backups will fail\n", cfg.Backup.ClickHouseClient, err)
	}
	if _, err := exec.LookPath(cfg.Reports.TypstBin); err != nil {
		fmt.Fprintf(os.Stderr, "warning: reports.typstBin (%s): %v; report PDFs will fail\n", cfg.Reports.TypstBin, err)
	}
	// What the server checks at start without the network: the target and
	// storage CA bundles' contents and the kv:// reference rules.
	if len(problems) == 0 {
		if err := targettls.Configure(cfg.TargetTLS.CABundleFile, cfg.TargetTLS.SystemRoots); err != nil {
			problems = append(problems, "targetTLS: "+err.Error())
		}
	}
	if err := configureRefPolicy(cfg); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := storageOptions(cfg); err != nil {
		problems = append(problems, "backup.storageCABundleFile: "+err.Error())
	}
	if _, err := email.FromConfig(cfg.Email); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return errors.New("config problems:\n  - " + strings.Join(problems, "\n  - "))
	}
	if db {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		d := &Deps{Cfg: cfg, Log: NewLogger(slog.LevelWarn)}
		if err := d.initKeyVault(); err != nil {
			return err
		}
		if err := d.openDatabase(ctx, 0); err != nil {
			return err
		}
		err := checkDatabase(ctx, d.DB)
		d.DB.Close()
		if err != nil {
			return err
		}
		// The Key Vault steps the server needs at start: without them it
		// exits right after "config ok" would have been printed.
		if err := checkKeyVault(ctx, d); err != nil {
			return err
		}
	}
	fmt.Println("config ok")
	return nil
}

// checkDatabase checks what the first migration needs: the pgcrypto
// extension, which some distributions ship in a separate contrib package.
func checkDatabase(ctx context.Context, db *store.DB) error {
	var ok bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pgcrypto')`).Scan(&ok); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if !ok {
		return errors.New("database: the pgcrypto extension is not available: install the PostgreSQL contrib package " +
			"(Rocky/Alma: postgresql16-contrib) or, on Azure Database for PostgreSQL, allow PGCRYPTO in azure.extensions")
	}
	return nil
}

// checkKeyVault reads the HMAC secret and wraps and unwraps a test value with
// the KEK, as the server does at start. Purge protection off is a warning:
// the server starts and shows it under Needs attention.
func checkKeyVault(ctx context.Context, d *Deps) error {
	cfg := d.Cfg
	if _, err := d.KV.GetSecret(ctx, cfg.KeyVault.Name, cfg.KeyVault.HMACSecretName); err != nil {
		if !(errors.Is(err, secrets.ErrSecretNotFound) && cfg.DevMode) {
			return fmt.Errorf("key vault: read the HMAC secret %s/%s: %w", cfg.KeyVault.Name, cfg.KeyVault.HMACSecretName, err)
		}
	}
	env := &secrets.Envelope{KV: d.KV}
	aad := []byte("olympos-check-config")
	sealed, err := env.Seal(ctx, []byte("check"), aad)
	if err == nil {
		_, err = env.Open(ctx, sealed, aad)
	}
	if err != nil {
		return fmt.Errorf("key vault: wrap and unwrap with the KEK %s/%s (needs Key Vault Crypto User): %w", cfg.KeyVault.Name, cfg.KeyVault.KEKName, err)
	}
	if err := checkReportSigningKey(ctx, d.KV, cfg.KeyVault.ReportSigningKeyName); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
	if rc, ok := d.KV.(secrets.RecoveryChecker); ok {
		okRec, level, err := rc.KEKRecoverable(ctx)
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "warning: could not check purge protection of the KEK: %v\n", err)
		case !okRec:
			fmt.Fprintf(os.Stderr, "warning: Key Vault purge protection is off (%s): enable soft delete and purge protection\n", level)
		}
	}
	return nil
}

// checkReportSigningKey signs a test digest with the report signing key
// and verifies it, as archiving a report does (docs/install.md, "The report
// signing key"). The key is needed only once a report definition has an
// archive destination, so a failure is a warning, at start and in
// check-config; archiving then fails with report.archive_failed.
func checkReportSigningKey(ctx context.Context, kv secrets.KeyVault, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	d := sha256.Sum256([]byte("olympos-check-report-signing"))
	sig, keyID, err := kv.Sign(ctx, name, d[:])
	if err == nil {
		err = reports.CheckKeyID(keyID, name)
	}
	if err == nil {
		err = kv.Verify(ctx, keyID, d[:], sig)
	}
	if err != nil {
		return fmt.Errorf("key vault: sign and verify with the report signing key %s (needs Key Vault Crypto User; archived reports fail until it works): %w", name, err)
	}
	return nil
}

// Run starts the server and blocks until SIGTERM.
func Run(cfgPath string) error {
	started := time.Now()
	log := NewLogger(slog.LevelInfo)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if cfg.DevMode {
		log.Warn("DEV MODE ENABLED: local key vault, dev login and insecure cookies are allowed. Never use in production.")
	}
	log.Info("sign-in mode", "auth_mode", cfg.Auth.Mode)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	d := &Deps{Cfg: cfg, Log: log}
	if err := d.initKeyVault(); err != nil {
		return err
	}
	if err := d.openDatabase(ctx, 2*time.Minute-time.Since(started)); err != nil {
		return err
	}
	defer d.DB.Close()
	if err := store.Migrate(ctx, d.DB); err != nil {
		return err
	}
	if err := RecordAuthMode(ctx, d.DB, cfg.Auth.Mode, log); err != nil {
		return fmt.Errorf("record the sign-in mode: %w", err)
	}
	if err := targettls.Configure(cfg.TargetTLS.CABundleFile, cfg.TargetTLS.SystemRoots); err != nil {
		return err
	}
	if err := configureRefPolicy(cfg); err != nil {
		return err
	}
	d.Envelope = &secrets.Envelope{KV: d.KV}
	hk, err := d.KV.GetSecret(ctx, cfg.KeyVault.Name, cfg.KeyVault.HMACSecretName)
	if errors.Is(err, secrets.ErrSecretNotFound) && cfg.DevMode {
		hk = make([]byte, 32)
		_, _ = rand.Read(hk)
		err = d.KV.SetSecret(ctx, cfg.KeyVault.Name, cfg.KeyVault.HMACSecretName, hk)
	}
	if err != nil {
		return fmt.Errorf("load hmac key: %w", err)
	}
	if d.HMAC, err = secrets.NewFingerprinter(hk); err != nil {
		return err
	}
	if err := checkReportSigningKey(ctx, d.KV, cfg.KeyVault.ReportSigningKeyName); err != nil {
		log.Warn("report signing key unusable", "err", err)
	}
	if d.CA, err = pki.LoadOrCreate(ctx, d.DB, d.Envelope); err != nil {
		return fmt.Errorf("internal ca: %w", err)
	}

	if err := d.startIngest(ctx); err != nil {
		return err
	}

	d.Gateway = gateway.New(d.DB, d.CA, log.With("component", "gateway"))
	d.InstanceID = uuid.New()
	d.Inventory = &inventory.Service{DB: d.DB, Log: log.With("component", "inventory"), Started: time.Now(),
		OfflineAlertAfter: cfg.Agents.OfflineAlertAfter, FlappingDisconnects: cfg.Agents.FlappingDisconnects, FlappingWindow: cfg.Agents.FlappingWindow}

	var wiring []Wiring
	for _, f := range moduleFactories {
		w, err := f(d)
		if err != nil {
			return err
		}
		wiring = append(wiring, w)
	}
	// Inventory hooks are installed after modules so they can append
	// OnTargetGone/OnTargetUpsert handlers.
	d.Inventory.Hooks(&d.Gateway.Hooks)

	srv := &server.Server{
		DB: d.DB, Log: log.With("component", "http"), Mode: cfg.Auth.Mode, TenantID: entraTenant(cfg),
		BootstrapAdmins: cfg.BootstrapAdmins, DevMode: cfg.DevMode, InsecureCookies: cfg.DevMode && strings.HasPrefix(cfg.PublicURL, "http://"),
		ExplorePerm: explore.PermOf(cfg.Metrics.ExploreRole),
	}
	srv.ProxyHops = cfg.ProxyHops()
	if cfg.Auth.Mode == config.AuthLocal {
		if srv.Local, err = d.localAuth(); err != nil {
			return err
		}
		srv.SessionAbsolute, srv.SessionIdle = cfg.Auth.Local.SessionAbsolute.D(), cfg.Auth.Local.SessionIdle.D()
	}
	if cfg.Auth.Mode == config.AuthEntra && cfg.Entra.ClientID != "" {
		srv.OIDC = &server.OIDC{TenantID: srv.TenantID, ClientID: cfg.Entra.ClientID, ClientSecretRef: cfg.Entra.ClientSecretRef,
			AuthorityHost: cfg.Entra.AuthorityHost, RedirectURL: strings.TrimRight(cfg.PublicURL, "/") + "/auth/callback", KV: d.KV}
	}
	if d.Cred != nil && !cfg.DevMode {
		srv.Directory = &server.Graph{BaseURL: cfg.Entra.GraphURL, Cred: d.Cred}
	} else {
		srv.Directory = server.LocalDirectory{DB: d.DB}
	}
	sub, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return err
	}
	srv.SPA = sub
	kek := newKEKWatch(d.KV, d.Log)
	kek.check(ctx)
	moreAttention := func(ctx context.Context, s *authz.Subject) ([]inventory.AttentionItem, error) {
		var out []inventory.AttentionItem
		for _, w := range wiring {
			if w.Attention == nil {
				continue
			}
			items, err := w.Attention(ctx, s)
			if err != nil {
				return nil, err
			}
			out = append(out, items...)
		}
		return out, nil
	}
	srv.Modules = append(srv.Modules, &inventory.API{DB: d.DB, Log: log.With("component", "inventory"), Gateway: d.Gateway, CA: d.CA,
		GatewayURL: cfg.AgentGatewayURL, AgentChart: os.Getenv("OLYMPOS_AGENT_CHART"), AgentSets: agentSets(),
		OfflineAlertAfter: cfg.Agents.OfflineAlertAfter, MoreAttention: moreAttention,
		SystemWarnings: func() []inventory.AttentionItem { return append(kek.Items(), srv.AuthWarnings(cfg.EntraIgnored())...) }})
	for _, w := range wiring {
		srv.Modules = append(srv.Modules, w.Modules...)
	}
	guard, err := newInstanceGuard(ctx, d.DB, log.With("component", "instances"), d.InstanceID, cfg.Experimental.MultiReplica)
	if err != nil {
		return fmt.Errorf("register server instance: %w", err)
	}
	srv.Ready = func(ctx context.Context) error {
		if err := d.DB.Ping(ctx); err != nil {
			return err
		}
		return guard.Ready()
	}

	// Gateway TLS. Certificates from files (gateway and UI) are reloaded on
	// SIGHUP; the internal-CA gateway certificate is issued at start.
	gwTLS, reloadGW, err := d.gatewayTLS()
	if err != nil {
		return err
	}
	gs := d.Gateway.GRPCServer(gwTLS)
	var ingestSrv *http.Server
	var ingestCert *certFile
	if d.Ingest != nil {
		var unregister func()
		if ingestSrv, ingestCert, unregister, err = d.ingestServer(); err != nil {
			return err
		}
		defer unregister()
	}
	var uiCert *certFile
	if cfg.Listen.TLSCertFile != "" {
		if uiCert, err = loadCertFile(cfg.Listen.TLSCertFile, cfg.Listen.TLSKeyFile); err != nil {
			return err
		}
	}
	go func() {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
			}
			for _, c := range []*certFile{reloadGW, uiCert, ingestCert} {
				if c == nil {
					continue
				}
				if err := c.reload(); err != nil {
					log.Error("SIGHUP: certificate not reloaded, keeping the current one", "err", err)
				} else {
					log.Info("SIGHUP: certificate reloaded", "file", c.certPath)
				}
			}
			log.Info("SIGHUP: other configuration changes need a restart")
		}
	}()
	gl, err := net.Listen("tcp", cfg.Listen.Gateway)
	if err != nil {
		return err
	}
	var il net.Listener
	if ingestSrv != nil {
		if il, err = net.Listen("tcp", cfg.Listen.Ingest); err != nil {
			return err
		}
	}

	var wg sync.WaitGroup
	start := func(f func(ctx context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	start(guard.run)
	start(d.Inventory.RunOfflineMonitor)
	start(kek.run)
	start(srv.CleanupSessions)
	if cfg.Auth.Mode == config.AuthEntra {
		start(srv.WatchDirectory)
		start(func(ctx context.Context) { d.principalSync(ctx, srv) })
	}
	if cfg.EntraIgnored() {
		start(func(ctx context.Context) { warnEntraIgnored(ctx, log) })
	}
	if srv.Local != nil {
		start(func(ctx context.Context) {
			schedule.RunLeader(ctx, d.DB, schedule.LockLocalUsers, 10*time.Minute, log.With("component", "localauth"), srv.Local.Tick)
		})
	}
	start(d.metricsLoop)
	for _, w := range wiring {
		for _, wk := range w.Workers {
			start(wk)
		}
	}

	httpSrv := &http.Server{Addr: cfg.Listen.HTTP, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	if uiCert != nil {
		httpSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: uiCert.get}
	}
	opsSrv := &http.Server{Addr: cfg.Listen.Metrics, Handler: srv.OpsHandler(), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 4)
	go func() { errc <- gs.Serve(gl) }()
	if ingestSrv != nil {
		go func() {
			if ingestSrv.TLSConfig != nil {
				errc <- ingestSrv.ServeTLS(il, "", "")
				return
			}
			errc <- ingestSrv.Serve(il)
		}()
	}
	go func() {
		if uiCert != nil {
			errc <- httpSrv.ListenAndServeTLS("", "")
			return
		}
		errc <- httpSrv.ListenAndServe()
	}()
	go func() { errc <- opsSrv.ListenAndServe() }()
	ingestAddr := "off"
	if ingestSrv != nil {
		ingestAddr = cfg.Listen.Ingest
	}
	log.Info("olympos server started", "http", cfg.Listen.HTTP, "gateway", cfg.Listen.Gateway, "metrics", cfg.Listen.Metrics, "ingest", ingestAddr)

	select {
	case <-ctx.Done():
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("listener failed", "err", err)
		}
		stop()
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdown)
	_ = opsSrv.Shutdown(shutdown)
	if ingestSrv != nil {
		// A run's stream may outlast the grace period: cut it, its session
		// dies with the process.
		if ingestSrv.Shutdown(shutdown) != nil {
			_ = ingestSrv.Close()
		}
	}
	workersDone := make(chan struct{})
	go func() { wg.Wait(); close(workersDone) }()
	stopServing(log, workersDone, d.Gateway, gs, defaultShutdownWaits)
	return nil // the database closes now (deferred)
}

// shutdownWaits bound the steps of stopServing.
type shutdownWaits struct{ workers, runners, grpc time.Duration }

// defaultShutdownWaits keep a stop, after the HTTP listeners, within about
// 25 seconds: inside Kubernetes' default grace period of 30 seconds when
// the HTTP shutdown is quick, as it usually is. A restore test's worker
// waits up to 5 seconds for its test server's removal once stopped.
var defaultShutdownWaits = shutdownWaits{workers: 15 * time.Second, runners: 6 * time.Second, grpc: 4 * time.Second}

// stopServing stops the workers and the gateway, in this order, once the
// HTTP listeners are shut and ctx is done:
//
//  1. The workers finish (workersDone), for up to w.workers: a restore
//     test's worker removes its test server over the runner's stream, so
//     the streams stay until then.
//  2. The runner streams end (Gateway.EndRunnerStreams), for up to
//     w.runners: each stream's end releases the runner's claim while the
//     database is still open, so the runner connects to another server, or
//     renews, at once. New runner streams are refused from then on, and the
//     agent and probe sessions that end after this record no disconnect:
//     the stop ends them, not the agent.
//  3. The gRPC server stops gracefully, for up to w.grpc, then at once: an
//     agent's or a probe's stream never ends on its own either.
//
// The caller closes the database after it returns.
func stopServing(log *slog.Logger, workersDone <-chan struct{}, runners interface{ EndRunnerStreams(context.Context) error },
	gs interface {
		GracefulStop()
		Stop()
	}, w shutdownWaits) {
	select {
	case <-workersDone:
	case <-time.After(w.workers):
		log.Warn("workers still running at shutdown; stopping anyway", "waited", w.workers.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), w.runners)
	if err := runners.EndRunnerStreams(ctx); err != nil {
		log.Warn("runner streams not all ended at shutdown; their claims lapse on their own", "waited", w.runners.String())
	}
	cancel()
	stopped := make(chan struct{})
	go func() { gs.GracefulStop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(w.grpc):
		log.Info("gateway streams still open at shutdown; closing them", "waited", w.grpc.String())
		gs.Stop()
		<-stopped
	}
}

// startIngest revokes the ingest credentials the last process left open
// (their secrets are gone with it), and opens the registry of ingest
// sessions when the endpoint is on. The revoke runs with the endpoint off
// too: the table is always there, and the endpoint may have been on before
// the restart.
func (d *Deps) startIngest(ctx context.Context) error {
	if err := ingest.MarkInterrupted(ctx, d.DB, time.Now()); err != nil {
		return err
	}
	if d.Cfg.IngestEnabled() {
		d.Ingest = ingest.NewRegistry(d.DB, d.HMAC, d.Cfg.Ingest.MaxRuns, nil)
	}
	return nil
}

func (d *Deps) initKeyVault() error {
	cfg := d.Cfg
	switch cfg.KeyVault.Provider {
	case "local":
		kv, err := localKeyVault(cfg.KeyVault.LocalDir)
		if err != nil {
			return err
		}
		d.KV = kv
		if cfg.KeyVault.Name == "" {
			cfg.KeyVault.Name = "local"
		}
		return nil
	case "azure":
		var err error
		if cfg.KeyVault.ManagedIdentityClientID != "" {
			d.Cred, err = azidentity.NewManagedIdentityCredential(&azidentity.ManagedIdentityCredentialOptions{
				ID: azidentity.ClientID(cfg.KeyVault.ManagedIdentityClientID)})
		} else {
			d.Cred, err = azidentity.NewDefaultAzureCredential(nil)
		}
		if err != nil {
			return fmt.Errorf("azure credential: %w", err)
		}
		d.KV = &secrets.AzureKeyVault{Cred: d.Cred, KEKVault: cfg.KeyVault.Name, KEKName: cfg.KeyVault.KEKName}
		return nil
	}
	return fmt.Errorf("unknown keyVault.provider %q", cfg.KeyVault.Provider)
}

// gatewayTLS is the gateway's TLS config; the returned certFile (nil for
// the internal-CA certificate) is reloaded on SIGHUP.
func (d *Deps) gatewayTLS() (*tls.Config, *certFile, error) {
	if d.Cfg.Gateway.TLSCertFile != "" {
		cf, err := loadCertFile(d.Cfg.Gateway.TLSCertFile, d.Cfg.Gateway.TLSKeyFile)
		if err != nil {
			return nil, nil, err
		}
		c := d.Gateway.TLSConfig(tls.Certificate{})
		c.Certificates, c.GetCertificate = nil, cf.get
		return c, cf, nil
	}
	hosts := append([]string{d.Cfg.GatewayHost()}, d.Cfg.Gateway.ExtraSANs...)
	get, err := d.internalServerCert("gateway", hosts, certValidity)
	if err != nil {
		return nil, nil, err
	}
	c := d.Gateway.TLSConfig(tls.Certificate{})
	c.Certificates = nil
	c.GetCertificate = get
	return c, nil, nil
}

// localAuth builds the local-accounts service (local mode, and the CLI).
func (d *Deps) localAuth() (*localauth.Service, error) {
	l := d.Cfg.Auth.Local
	h, err := localauth.NewHasher(localauth.DefaultParams, l.MaxConcurrentHashes, 0)
	if err != nil {
		return nil, err
	}
	return localauth.New(localauth.Service{DB: d.DB, Log: d.Log.With("component", "localauth"), Hasher: h, Envelope: d.Envelope,
		HMAC: d.HMAC, Cfg: localauth.Config{PublicURL: d.Cfg.PublicURL, InviteTTL: l.InviteTTL.D(), InactivityStale: l.InactivityStale.D()}}), nil
}

// warnEntraIgnored logs the upgrade warning at start and every hour, so it
// stays visible in the log of a long-running server (local-auth decision 7).
func warnEntraIgnored(ctx context.Context, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		log.Warn(config.EntraIgnoredWarning)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *Deps) principalSync(ctx context.Context, srv *server.Server) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute): // first run shortly after start
		}
		if !srv.DirectoryAvailable() {
			d.Log.Warn("principal sync skipped: Microsoft Graph is not available (User.ReadBasic.All)")
		} else if err := server.SyncPrincipals(ctx, d.DB, srv.Directory, srv.Issuer(), d.Log.With("component", "principal-sync")); err != nil && ctx.Err() == nil {
			d.Log.Error("principal sync", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *Deps) metricsLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		var online, backlog int
		_ = d.DB.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE status = 'online'`).Scan(&online)
		_ = d.DB.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE delivered_at IS NULL`).Scan(&backlog)
		metrics.AgentsOnline.Set(float64(online))
		metrics.OutboxBacklog.Set(float64(backlog))
		metrics.Tunnels.Set(float64(d.Gateway.TunnelCount()))
		rows, err := d.DB.Query(ctx, `SELECT status, count(*) FROM change_requests GROUP BY status`)
		if err == nil {
			for rows.Next() {
				var st string
				var n int
				if rows.Scan(&st, &n) == nil {
					metrics.ChangeRequests.WithLabelValues(st).Set(float64(n))
				}
			}
			rows.Close()
		}
		if err := restore.RefreshTestMetrics(ctx, d.DB); err != nil && ctx.Err() == nil {
			d.Log.Warn("restore test metrics", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// PublicLink builds an absolute link for notifications.
func (d *Deps) PublicLink(path string) string {
	u, err := url.Parse(d.Cfg.PublicURL)
	if err != nil {
		return path
	}
	return strings.TrimRight(u.String(), "/") + path
}

// Mount helper for modules that only need a routes func.
type RoutesFunc func(r chi.Router)

func (f RoutesFunc) Routes(r chi.Router) { f(r) }

// agentSets parses OLYMPOS_AGENT_INSTALL_SETS ("k=v,k2=v2") into extra
// --set lines for the generated agent install command.
func agentSets() []string {
	var out []string
	for _, kv := range strings.Split(os.Getenv("OLYMPOS_AGENT_INSTALL_SETS"), ",") {
		if kv = strings.TrimSpace(kv); strings.Contains(kv, "=") && !strings.ContainsAny(kv, " \t;|&$`'\"") {
			out = append(out, kv)
		}
	}
	return out
}

// configureRefPolicy reserves Olympos' own Key Vault secrets and loads the
// rules for references users enter (security review #2).
func configureRefPolicy(cfg *config.Server) error {
	reserved := []secrets.Ref{{Vault: cfg.KeyVault.Name, Secret: cfg.KeyVault.HMACSecretName}, {Vault: cfg.KeyVault.Name, Secret: cfg.KeyVault.KEKName}}
	for _, ref := range []string{cfg.Database.DSNRef, cfg.Entra.ClientSecretRef, cfg.Slack.BotTokenRef, cfg.Email.SMTP.PasswordRef} {
		if r, err := secrets.ParseRef(ref); err == nil {
			reserved = append(reserved, r)
		}
	}
	rules := make([]secrets.RefRule, len(cfg.KeyVault.References))
	for i, r := range cfg.KeyVault.References {
		rules[i] = secrets.RefRule{Ref: r.Ref, Scope: r.Scope}
	}
	return secrets.ConfigureRefPolicy(rules, reserved, nil)
}
