// Package backup implements backup jobs, the scheduler, workers and engines
// (SPEC §10). Engines never see Blob credentials and the cluster never sees
// database credentials: the server connects through the agent tunnel.
package backup

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Warewave-Technology/olympos/internal/blob"
)

// TargetInfo is what an engine knows about its target.
type TargetInfo struct {
	ID            string
	ClusterID     string
	ClusterName   string
	Namespace     string
	Service       string
	Port          int
	Engine        string // postgresql | clickhouse | vault
	VaultProvider string
	TLSServerName string // SNI / verify name (default <service>.<namespace>.svc)
}

// Credential is the resolved login for a run. Secret MUST be zeroed by the
// caller after use (the worker does this).
type Credential struct {
	Username string
	Secret   []byte
}

// EngineContext is passed to every engine call.
type EngineContext struct {
	Target TargetInfo
	// Dial opens a new tunnel to the target. Engines that need several
	// connections (pg_dump per database) call it repeatedly.
	Dial func(ctx context.Context) (net.Conn, error)
	// UseTLS is true in transfer mode e2e-tls (default): the engine MUST
	// speak verified TLS end-to-end with the target whenever the target
	// supports it. Without TLS on the target a password MUST NOT cross the
	// connection: PostgreSQL only logs in with SCRAM-SHA-256, ClickHouse and
	// Vault are refused. The engine reports RunResult.TLS=false (also with
	// the error) so the tls.missing finding opens.
	// False in "compressed" mode (plaintext inside the cluster).
	UseTLS bool
	// TLSServerName to verify; InsecureSkipVerify is never used. RootCAs is
	// left to the engine: the configured target bundle, plus the system pool
	// with targetTLS.systemRoots or TrustSystemRoots.
	TLSServerName string
	// TrustSystemRoots: the target was configured by an admin, not
	// discovered (Olympos' own database), so public CAs may vouch for it.
	TrustSystemRoots bool
	// Credential returns the login (database user, or AppRole for Vault).
	Credential func(ctx context.Context) (Credential, error)
	Options    json.RawMessage
	// Test is a dry run: produce a small artifact (e.g. schema only).
	Test bool
}

// RunResult is engine metadata stored in the manifest.
type RunResult struct {
	ServerVersion string `json:"server_version"`
	ToolVersion   string `json:"tool_version,omitempty"`
	// TLS reports whether the run spoke TLS with the target (nil = unknown).
	// false opens the tls.missing finding (SPEC §7, §13.4).
	TLS     *bool          `json:"tls,omitempty"`
	Details map[string]any `json:"details,omitempty"`
	// SourceSizes is what each database of the backup held on disk just
	// before it was read, by name; nil when it is not known (a dry run, a
	// target that did not say it). It never fails a run. It is recorded with
	// the run (backup_runs.source_sizes) and in its manifest
	// (SourceSizesDetail).
	SourceSizes map[string]int64 `json:"source_sizes,omitempty"`
}

// SourceSizesDetail is the manifest detail that holds RunResult.SourceSizes.
const SourceSizesDetail = "source_sizes"

// MaxSourceBytes is the most a run's databases are believed to hold, in all:
// 1 EiB. The sizes are the target's word, and a sum past int64 would break
// what reads them. An engine reports no size past it.
const MaxSourceBytes = 1 << 60

// knownSizes is SourceSizes, or nil when a name of them cannot be stored as
// it is: jsonb takes no NUL, which ClickHouse allows in a name, and a name
// that is not UTF-8 would become another one. The run's copies are stored by
// then, so the sizes must not fail what records them; and without one of the
// databases the rest would be too little for a restore test.
func (r *RunResult) knownSizes() map[string]int64 {
	for name := range r.SourceSizes {
		if strings.Contains(name, "\x00") || !utf8.ValidString(name) {
			return nil
		}
	}
	return r.SourceSizes
}

// manifestDetails is what the manifest's details get from the engine: its
// Details, and the source's sizes when they are known. The map is the
// caller's: each copy of a run writes its own manifest.
func (r *RunResult) manifestDetails() map[string]any {
	m := make(map[string]any, len(r.Details)+1)
	for k, v := range r.Details {
		m[k] = v
	}
	if sizes := r.knownSizes(); len(sizes) > 0 {
		m[SourceSizesDetail] = sizes
	}
	return m
}

// Privilege is one line of the connection test.
type Privilege struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// ConnectionTest is the result of TestConnection (API shape).
type ConnectionTest struct {
	OK            bool        `json:"ok"`
	ServerVersion string      `json:"server_version"`
	TLS           bool        `json:"tls"`
	Privileges    []Privilege `json:"privileges"`
	Databases     []string    `json:"databases"`
	Error         string      `json:"error,omitempty"`
	// ErrorKind is what failed, when the engine can tell: ConnErrTLS,
	// ConnErrAuth or ConnErrOffline.
	ErrorKind string `json:"error_kind,omitempty"`
	// Reached: the target answered (TLS is known) even if the test failed,
	// so the tls.missing finding is opened or resolved.
	Reached bool `json:"-"`
}

// Engine is a backup engine.
type Engine interface {
	Name() string
	// Ext is the blob extension, e.g. "tar" or "snap".
	Ext() string
	ContentType() string
	TestConnection(ctx context.Context, ec EngineContext) (*ConnectionTest, error)
	// Run streams the backup into w (single blob). The worker hashes and
	// counts bytes; engines must not buffer whole backups in memory or disk.
	Run(ctx context.Context, ec EngineContext, w io.Writer) (*RunResult, error)
}

// OptionsEnv is what the validation of engine_options may depend on besides
// the options themselves: the server configuration.
type OptionsEnv struct {
	// IngestEnabled is true when the ingest endpoint of native ClickHouse
	// backups is on (ingest.url is set).
	IngestEnabled bool
}

// OptionsChecker is implemented by engines that validate engine_options when
// a job is created or its options are changed. It returns field errors keyed
// by the engine_options field ("method"), or "engine_options" for the whole
// object; nil when the options are valid. Engines without it accept any
// JSON object.
type OptionsChecker interface {
	CheckOptions(raw json.RawMessage, env OptionsEnv) map[string]string
}

var (
	enginesMu sync.RWMutex
	engines   = map[string]Engine{}
)

// RegisterEngine makes an engine available (call from init()).
func RegisterEngine(e Engine) {
	enginesMu.Lock()
	defer enginesMu.Unlock()
	engines[e.Name()] = e
}

// EngineFor returns the engine registered for name.
func EngineFor(name string) (Engine, bool) {
	enginesMu.RLock()
	defer enginesMu.RUnlock()
	e, ok := engines[name]
	return e, ok
}

// CredentialProvider supplies credentials for engines whose login is not a
// user-entered credential (Vault: the Olympos AppRole). Registered by the
// vaults module.
type CredentialProvider func(ctx context.Context, t TargetInfo) (Credential, error)

var (
	credProvMu sync.RWMutex
	credProvs  = map[string]CredentialProvider{}
)

// RegisterCredentialProvider sets the provider for an engine name.
func RegisterCredentialProvider(engine string, p CredentialProvider) {
	credProvMu.Lock()
	defer credProvMu.Unlock()
	credProvs[engine] = p
}

// CredentialProviderFor returns the provider for engine, if any.
func CredentialProviderFor(engine string) (CredentialProvider, bool) {
	credProvMu.RLock()
	defer credProvMu.RUnlock()
	p, ok := credProvs[engine]
	return p, ok
}

// ---------------------------------------------------------------- restore

// Progress is what a restore reports while it runs; the restore executor
// stores the latest one (restore_requests.progress, throttled).
type Progress struct {
	// Phase: "verify" (the checksum pass), "check" (the target re-check),
	// "globals" (PostgreSQL roles) or "restore".
	Phase    string `json:"phase,omitempty"`
	Database string `json:"database,omitempty"`
	Table    string `json:"table,omitempty"`
	// Bytes of the backup read so far, of Total.
	Bytes int64 `json:"bytes"`
	Total int64 `json:"total,omitempty"`
	// Done lists the databases restored so far. Created lists the
	// databases the restore created on the target so far, cumulatively:
	// after a failure (or a stopped server) they stay and are listed, never
	// dropped. Report a database here right after creating it.
	Done    []string `json:"done,omitempty"`
	Created []string `json:"created,omitempty"`
}

// RestoreContext is passed to Restorer.Restore. The embedded EngineContext
// dials the restore target (not a job's) with the request's credential;
// its Options are the target's engine options (the CA bundle).
type RestoreContext struct {
	EngineContext
	// RequestID is the restore request's id: it names what the restore
	// creates outside the databases (ClickHouse Keeper paths of
	// Replicated tables, /olympos-restore/<request id>/...).
	RequestID string
	// Archive is the backup copy for random reads (PostgreSQL, ClickHouse
	// zip archives; each entry's CRC-32 is checked by archive/zip); nil for
	// Vault. Its SHA-256 was verified before Restore is called. Small reads
	// are served from a read-ahead window; the executor closes it.
	Archive blob.Object
	// Snapshot is the Vault/OpenBao snapshot, front to back; nil otherwise.
	Snapshot io.Reader
	// Databases to restore (empty for Vault).
	Databases []string
	// Options are the request's restore options (restore.Options as JSON:
	// globals, superuser, tls_ca_pem, notes).
	Options json.RawMessage
	// Superuser: the PostgreSQL credential is a superuser (owners,
	// privileges and globals are kept).
	Superuser bool
	// TestServer: the target is a restore test's throwaway server on a
	// restore runner, not a restore request's target. Without Superuser,
	// PostgreSQL leaves out publications and subscriptions there (only a
	// superuser may create some of them).
	TestServer bool
	// Progress reports progress; never nil. Cheap to call often.
	Progress func(Progress)
}

// RestoreItem is the result for one database (or the snapshot).
type RestoreItem struct {
	Name string `json:"name"`
	// Status: succeeded | failed | skipped.
	Status string `json:"status"`
	// Bytes of the backup restored for this item.
	Bytes int64 `json:"bytes"`
	// Duration in seconds.
	Duration float64 `json:"duration_seconds"`
	Tables   int     `json:"tables"`
	// Rows written (ClickHouse); counted by the check after a PostgreSQL
	// restore test (RestoreChecker), partitioned tables once.
	Rows int64 `json:"rows"`
	// Skipped lists what was not restored, with the reason (roles that
	// exist, external tables with their DDL, ...).
	Skipped []string `json:"skipped,omitempty"`
	Error   string   `json:"error,omitempty"`
	// TableResults are the item's tables one by one (restore tests read
	// them), at most MaxTableResults, failures first (CapTableResults);
	// TableResultsTruncated counts those left out of the list.
	TableResults          []TableResult `json:"table_results,omitempty"`
	TableResultsTruncated int           `json:"table_results_truncated,omitempty"`
	// Checked is what the check after a restore test counted of all the
	// item's relations (RestoreChecker; TableResults may be capped); nil
	// when no check ran. Not stored.
	Checked *CheckCounts `json:"-"`
}

// CheckCounts is what RestoreChecker counted of one database's relations.
type CheckCounts struct {
	// ToRead are the relations that hold rows to read: the entries of the
	// table of contents, the ones it did not keep included, but foreign
	// tables and materialized views that were not populated.
	ToRead int
	// Read were counted. TimeUp were not read because the test's time ran
	// out; Ambiguous because their name is ambiguous in the table of
	// contents.
	Read, TimeUp, Ambiguous int
}

// TableResult is what a restore, or the check after it, found for one
// table (or view, dictionary, ...) of a database.
type TableResult struct {
	// Name is schema.table (PostgreSQL) or the table (ClickHouse).
	Name string `json:"name"`
	// Kind: TableKind*.
	Kind string `json:"kind"`
	// RowsBackup are the rows the backup holds (ClickHouse only).
	RowsBackup *int64 `json:"rows_backup,omitempty"`
	// RowsRestored: ClickHouse logical, the rows sent; ClickHouse native
	// and PostgreSQL, the rows counted on the target after the restore.
	RowsRestored *int64 `json:"rows_restored,omitempty"`
	// Status: Table* (match, mismatch, read, not_read, unreadable,
	// left_out, created).
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// TableResult kinds.
const (
	TableKindTable            = "table"
	TableKindPartitioned      = "partitioned"
	TableKindMaterializedView = "materialized_view"
	TableKindView             = "view"
	TableKindDictionary       = "dictionary"
	TableKindForeign          = "foreign"
)

// TableResult statuses.
const (
	// TableMatch: the rows restored are the backup's (ClickHouse).
	TableMatch = "match"
	// TableMismatch: they are not, or the table's data failed to load.
	TableMismatch = "mismatch"
	// TableRead: counted after the restore (PostgreSQL).
	TableRead = "read"
	// TableNotRead: on the target, not counted (a foreign table, the time
	// ran out).
	TableNotRead = "not_read"
	// TableUnreadable: missing from the target, or its count failed.
	TableUnreadable = "unreadable"
	// TableLeftOut: in the backup, not restored (the reason says why).
	TableLeftOut = "left_out"
	// TableCreated: restored without rows to compare (a view, a
	// dictionary, ...).
	TableCreated = "created"
)

// MaxTableResults bounds an item's TableResults.
const MaxTableResults = 500

// tableResultRank orders the results kept: failures, then what was not
// checked, then the rest.
func tableResultRank(status string) int {
	switch status {
	case TableMismatch, TableUnreadable:
		return 0
	case TableNotRead, TableLeftOut:
		return 1
	}
	return 2
}

// CapTableResults orders the item's table results failures first (else in
// their order) and keeps MaxTableResults of them; TableResultsTruncated
// counts the rest.
func (it *RestoreItem) CapTableResults() {
	slices.SortStableFunc(it.TableResults, func(a, b TableResult) int {
		return tableResultRank(a.Status) - tableResultRank(b.Status)
	})
	if n := len(it.TableResults); n > MaxTableResults {
		it.TableResultsTruncated += n - MaxTableResults
		it.TableResults = slices.Clip(it.TableResults[:MaxTableResults])
	}
}

// ScrubTableResults scrubs the names and reasons of the item's table
// results.
func (it *RestoreItem) ScrubTableResults(s *SecretScrubber) {
	for i := range it.TableResults {
		it.TableResults[i].Name = s.Scrub(it.TableResults[i].Name)
		it.TableResults[i].Reason = s.Scrub(it.TableResults[i].Reason)
	}
}

// RestoreResult is what a restore did. A restorer returns it also with an
// error, filled as far as it got: Created always lists the databases it
// created (they are left in place after a failure).
type RestoreResult struct {
	Items   []RestoreItem `json:"items"`
	Notes   []string      `json:"notes"`
	Created []string      `json:"created"`
	// TOC holds, by database, the relations the PostgreSQL archives list,
	// for RestoreChecker.CheckRestored. Not stored.
	TOC map[string]RestoreTOC `json:"-"`
}

// RestoreTOC is what the table of contents of one database's PostgreSQL
// archive lists of its relations.
type RestoreTOC struct {
	// Entries are its TABLE, MATERIALIZED VIEW and FOREIGN TABLE entries
	// as pg_restore --list prints them after the dump ID and OIDs:
	// "<desc> <schema> <name> <owner>", names unquoted (any of them may
	// hold spaces).
	Entries []string
	// TooMany counts the entries past the most a restore keeps; TooLong
	// those too long to be a relation's. They are not in Entries.
	TooMany, TooLong int
}

// RestoreChecker is implemented by restorers that can check a restored
// database after the restore (a restore test): every relation of toc (by
// database, RestoreResult.TOC) exists and is read, until deadline. One item
// per database, with its TableResults; the entries the TOC did not keep are
// counted in Tables and TableResultsTruncated, and named in Skipped. An
// error when the check could not run at all.
type RestoreChecker interface {
	CheckRestored(ctx context.Context, ec EngineContext, databases []string, toc map[string]RestoreTOC, deadline time.Time) ([]RestoreItem, error)
}

// TestServerPreparer is implemented by restorers whose restore tests
// prepare the throwaway server on a restore runner before the restore, with
// the server's admin credential (ec): the server is fresh, and nothing else
// uses it.
type TestServerPreparer interface {
	PrepareTestServer(ctx context.Context, ec EngineContext, p TestServerPrep) error
}

// TestServerPrep is what a restore test prepares on its server.
type TestServerPrep struct {
	// User and Password, when User is set, are a login to create for the
	// restore (PostgreSQL: LOGIN CREATEDB, nothing more). The caller zeroes
	// Password.
	User     string
	Password []byte
	// StopMerges stops background merges (ClickHouse: SYSTEM STOP
	// MERGES), so the rows are counted before any merge.
	StopMerges bool
}

// Restorer is the restore direction of an engine (docs/design/ui-restore.md
// "Engines"). It never drops or replaces anything on the target.
type Restorer interface {
	Restore(ctx context.Context, rc RestoreContext) (*RestoreResult, error)
}

var (
	restorersMu sync.RWMutex
	restorers   = map[string]Restorer{}
)

// RegisterRestorer makes restores of engine possible (call from init()).
func RegisterRestorer(engine string, r Restorer) {
	restorersMu.Lock()
	defer restorersMu.Unlock()
	restorers[engine] = r
}

// RestorerFor returns the restorer registered for engine.
func RestorerFor(engine string) (Restorer, bool) {
	restorersMu.RLock()
	defer restorersMu.RUnlock()
	r, ok := restorers[engine]
	return r, ok
}
