package backup

// Incrementals of native backups (design docs/design/clickhouse-native.md
// §7): a job with incrementals takes a full backup on the first run of the
// week and of the month, by its time zone, and on every run with a weekly or
// monthly copy; an incremental on the other runs, so a chain spans at most
// one week and holds daily copies only after its full (R45). The base is
// the latest run of the job that succeeded on every destination and whose
// manifests verify; a partial run is never a base, nor a test run (R40). The
// run's credential reads the base chain, and the endpoint serves it from
// the run's first destination: only objects the chain's verified manifests
// list, each checked against its manifest while it streams (chainSource).
// An incremental keeps its chain at least weekly (retagChain): every member
// lives at least the weekly retention from its creation, which outlasts the
// week's daily incrementals when weekly retention ≥ daily retention + 7 days.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// nativeMaxChain is the longest chain, its full and the new incremental
// included; a run that would make it longer is a full. It bounds what a run
// reads and verifies before its BACKUP (each manifest up to 64 MiB): a job
// that runs more often than daily gets a full every nativeMaxChain runs.
const nativeMaxChain = 32

// errChainUnusable: what the database holds of the latest run is not a
// chain (its read scope). The run is a full, with a warning.
var errChainUnusable = errors.New("not a base chain")

// nativeChain is the base chain of an incremental: its runs, the full first
// and the base last, and where each run's copies are. loadChain adds the
// verified manifests and the destinations they are on.
type nativeChain struct {
	// Runs are the chain's runs, the full first, the base last.
	Runs []uuid.UUID
	// copies are each run's succeeded copies by destination, as Runs.
	copies []map[uuid.UUID]chainCopy
	// Set by loadChain: the signed manifests as stored and as verified, as
	// Runs, and the run's destinations, the one the chain is read from
	// first.
	signed    [][]byte
	manifests []NativeChainManifest
	dests     []*nativeDest
}

// chainCopy is one run's copy on a destination; started is when the copy
// was started (its objects' locks count from it).
type chainCopy struct {
	dir, sha256, tier string
	started           time.Time
}

// base is the chain's last run, the incremental's base.
func (c *nativeChain) base() uuid.UUID { return c.Runs[len(c.Runs)-1] }

// prefixes are the chain's bucket prefixes, the full first: the
// credential's read scope.
func (c *nativeChain) prefixes() []string {
	out := make([]string, len(c.Runs))
	for i, r := range c.Runs {
		out[i] = r.String() + "/"
	}
	return out
}

// on is the chain on one of its destinations only.
func (c *nativeChain) on(d *nativeDest) *nativeChain {
	o := *c
	o.dests = []*nativeDest{d}
	return &o
}

// periodStart is when the chain of a run at now may start, in loc: the
// start of now's ISO week (Monday 00:00), or of its month when that is
// later. The first run of the week and of the month is a full (R45).
func periodStart(now time.Time, loc *time.Location) time.Time {
	t := now.In(loc)
	wd := (int(t.Weekday()) + 6) % 7 // Monday = 0
	week := time.Date(t.Year(), t.Month(), t.Day()-wd, 0, 0, 0, 0, loc)
	if month := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc); month.After(week) {
		return month
	}
	return week
}

// selectBase returns the base chain of the job's next native run at now, or
// nil when the run is a full backup. The candidate is the latest native run
// of the job since the start of now's week, or month when later (job time
// zone, periodStart), that ended succeeded or partial, other than a test
// run. It is no base, and the run a full, when it is partial, when an
// incremental of the job failed after it (it may have failed on its base),
// or when its chain with the new run is longer than nativeMaxChain, starts
// before the period, or holds a run that is not a succeeded run of the job
// or is a test run. Its chain is its credential's read scope and itself; a
// read scope that is not a chain is errChainUnusable. Whether the chain is
// on every destination, and verifies, is loadChain's.
func selectBase(ctx context.Context, q store.Querier, job *Job, now time.Time) (*nativeChain, error) {
	loc, err := time.LoadLocation(job.Timezone)
	if err != nil {
		slog.Default().Warn("native backup: the job's time zone is not known; its weeks and months are taken in UTC",
			"job_id", job.ID, "timezone", job.Timezone, "err", err)
		loc = time.UTC
	}
	start := periodStart(now, loc)
	var base uuid.UUID
	var status string
	var read []byte
	var at time.Time
	err = q.QueryRow(ctx, `SELECT r.id, r.status, COALESCE(c.scope -> 'read', '[]'::jsonb), COALESCE(r.scheduled_for, r.started_at)
		FROM backup_runs r JOIN ingest_credentials c ON c.run_id = r.id AND c.kind = 'backup'
		WHERE r.job_id = $1 AND r.trigger <> 'test' AND r.status IN ('succeeded', 'partial') AND r.finished_at IS NOT NULL
			AND COALESCE(r.scheduled_for, r.started_at) >= $2
		ORDER BY COALESCE(r.scheduled_for, r.started_at) DESC, r.started_at DESC LIMIT 1`, job.ID, start).Scan(&base, &status, &read, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if status != "succeeded" {
		return nil, nil
	}
	var failed bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM backup_runs r JOIN ingest_credentials c ON c.run_id = r.id AND c.kind = 'backup'
		WHERE r.job_id = $1 AND r.trigger <> 'test' AND r.status = 'failed' AND c.scope -> 'read' IS NOT NULL
			AND COALESCE(r.scheduled_for, r.started_at) > $2)`, job.ID, at).Scan(&failed); err != nil {
		return nil, err
	}
	if failed {
		return nil, nil
	}
	var prefixes []string
	if err := json.Unmarshal(read, &prefixes); err != nil {
		return nil, fmt.Errorf("%w: the read scope of run %s: %v", errChainUnusable, base, err)
	}
	// The chain is the base's and the base; the new run makes one more.
	if len(prefixes)+2 > nativeMaxChain {
		return nil, nil
	}
	c := &nativeChain{}
	for _, p := range prefixes {
		id, err := uuid.Parse(strings.TrimSuffix(p, "/"))
		if err != nil || id.String()+"/" != p {
			return nil, fmt.Errorf("%w: the read scope of run %s holds %q, not a run's prefix", errChainUnusable, base, p)
		}
		c.Runs = append(c.Runs, id)
	}
	c.Runs = append(c.Runs, base)

	rows, err := q.Query(ctx, `SELECT id, job_id, status, trigger, COALESCE(scheduled_for, started_at) FROM backup_runs WHERE id = ANY($1)`, c.Runs)
	if err != nil {
		return nil, err
	}
	good := map[uuid.UUID]bool{}
	var first time.Time
	for rows.Next() {
		var id, jobID uuid.UUID
		var st, trigger string
		var at time.Time
		if err := rows.Scan(&id, &jobID, &st, &trigger, &at); err != nil {
			rows.Close()
			return nil, err
		}
		good[id] = jobID == job.ID && st == "succeeded" && trigger != "test"
		if id == c.Runs[0] {
			first = at
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range c.Runs {
		if !good[id] {
			return nil, nil
		}
	}
	if first.Before(start) {
		return nil, nil
	}

	c.copies = make([]map[uuid.UUID]chainCopy, len(c.Runs))
	index := map[uuid.UUID]int{}
	for i, id := range c.Runs {
		c.copies[i], index[id] = map[uuid.UUID]chainCopy{}, i
	}
	rows, err = q.Query(ctx, `SELECT run_id, destination_id, blob_path, sha256, tier, COALESCE(started_at, finished_at) FROM backup_run_copies
		WHERE run_id = ANY($1) AND status = 'succeeded'`, c.Runs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var run, dest uuid.UUID
		var cc chainCopy
		if err := rows.Scan(&run, &dest, &cc.dir, &cc.sha256, &cc.tier, &cc.started); err != nil {
			return nil, err
		}
		c.copies[index[run]][dest] = cc
	}
	return c, rows.Err()
}

// loadChain checks that every run of the chain has a succeeded copy, of the
// same manifest, on every destination of the run (live), reads the chain's
// signed manifests from the first of them and verifies them as a chain
// whose last is the base (NativeEngine.VerifyNativeChain). An error says the
// chain is no base.
func (w *Worker) loadChain(ctx context.Context, eng NativeEngine, c *nativeChain, live []*nativeDest) error {
	if len(live) == 0 {
		return errors.New("no destination")
	}
	for i, run := range c.Runs {
		var sha string
		for _, d := range live {
			cc, ok := c.copies[i][d.ref.ID]
			switch {
			case !ok:
				return fmt.Errorf("run %s has no copy on %s", run, d.ref.Name)
			case sha != "" && cc.sha256 != sha:
				return fmt.Errorf("run %s has another manifest on %s", run, d.ref.Name)
			}
			sha = cc.sha256
		}
	}
	r, ok := live[0].w.(blob.Reader)
	if !ok {
		return fmt.Errorf("%s cannot be read", live[0].ref.Name)
	}
	signed := make([][]byte, len(c.Runs))
	for i, run := range c.Runs {
		raw, err := readSidecarManifest(ctx, r, ManifestPath(c.copies[i][live[0].ref.ID].dir, run))
		if err != nil {
			return fmt.Errorf("the manifest of run %s: %w", run, err)
		}
		signed[i] = raw
	}
	ms, err := eng.VerifyNativeChain(ctx, w.Native.KV, w.Native.ManifestKeyName, c.base().String(), signed)
	if err != nil {
		return err
	}
	for i, m := range ms {
		if m.RunID != c.Runs[i].String() || m.SHA256 != c.copies[i][live[0].ref.ID].sha256 {
			return fmt.Errorf("the manifest of run %s is not the one its copies were written with", c.Runs[i])
		}
	}
	c.signed, c.manifests, c.dests = signed, ms, live
	return nil
}

// readSidecarManifest reads a native run's sidecar at path, at most
// MaxNativeSidecarBytes, and returns the signed manifest in its Details, as
// stored.
func readSidecarManifest(ctx context.Context, r blob.Reader, path string) ([]byte, error) {
	o, err := r.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	defer o.Close()
	if o.Size() > MaxNativeSidecarBytes {
		return nil, fmt.Errorf("the sidecar is %d bytes, over the %d bytes a reader takes", o.Size(), MaxNativeSidecarBytes)
	}
	b, err := io.ReadAll(io.NewSectionReader(o, 0, o.Size()))
	if err != nil {
		return nil, err
	}
	var side struct {
		Details map[string]json.RawMessage `json:"details"`
	}
	if err := json.Unmarshal(b, &side); err != nil {
		return nil, fmt.Errorf("the sidecar: %w", err)
	}
	raw := side.Details[NativeManifestDetail]
	if len(raw) == 0 {
		return nil, errors.New("the sidecar holds no native manifest")
	}
	return raw, nil
}

// tierRank orders the tiers by how long they are kept; -1 for a tier it
// does not know.
func tierRank(tier string) int {
	return slices.Index([]string{"test", "daily", "weekly", "monthly"}, tier)
}

// retagChain keeps the chain of an incremental of tier (design §7,
// Retention; R45): on each of the chain's destinations, every run whose copy
// is of a shorter tier than weekly, or than tier when that is longer, gets
// its objects and its manifest re-tagged to it, complete, and, where the
// destination locks objects, locked for it from the copy's start (retag;
// the lock is only ever extended). A member then lives at least the weekly
// retention from its creation, and no tier is lowered. An unknown tier, the
// incremental's or a member's, fails it. ret is the job's retention, from
// when the incremental's copy was started.
//
// Every member, the ones left at their tier included, is also locked at
// least as long as the incremental (relock; security review v0.5 #10):
// with a daily retention longer than the weekly one, the incremental's own
// lock would otherwise outlast the base it needs, and a compromised server
// could overwrite the base before the incremental's date.
//
// The comparison is with the tier a member's copy was written with (its row
// is frozen), not with its tags now. That is safe: a member's tags only ever
// go from its copy's tier to weekly, as every incremental is a daily copy
// (monthly and weekly copies are fulls), so a re-tag to weekly again is the
// same, and a member written weekly or monthly keeps its tags.
func retagChain(ctx context.Context, chain *nativeChain, tier string, ret Retention, from time.Time) error {
	if tierRank(tier) < 0 {
		return fmt.Errorf("the incremental's tier %q is not one Olympos knows", tier)
	}
	floor, err := lockUntil(tier, ret, from)
	if err != nil {
		return err
	}
	target := "weekly"
	if tierRank(tier) > tierRank(target) {
		target = tier
	}
	for _, d := range chain.dests {
		for i, run := range chain.Runs {
			cc := chain.copies[i][d.ref.ID]
			rank := tierRank(cc.tier)
			if rank < 0 {
				return fmt.Errorf("run %s: its copy's tier %q is not one Olympos knows", run, cc.tier)
			}
			rd := &nativeDest{ref: d.ref, w: d.w, dir: cc.dir, tier: target, ret: ret, from: cc.started, atLeast: floor}
			keep := rank >= tierRank(target)
			if keep {
				rd.tier = cc.tier
				err = relock(ctx, rd, run.String(), chain.manifests[i].Objects)
			} else {
				err = retag(ctx, rd, run.String(), chain.manifests[i].Objects)
			}
			if err != nil {
				return fmt.Errorf("run %s: %w", run, err)
			}
			until, err := rd.until()
			if err != nil {
				return err
			}
			side := ManifestPath(cc.dir, run)
			if err := blob.ExtendLock(ctx, d.w, side, until); err != nil {
				return fmt.Errorf("run %s: the manifest: %w", run, err)
			}
			if keep {
				continue
			}
			if err := d.w.(tagSetter).SetTags(ctx, side, rd.tags(StateComplete)); err != nil {
				return fmt.Errorf("run %s: the manifest: %w", run, err)
			}
		}
	}
	return nil
}

// chainSource is the ingest.Source of an incremental's run: the objects of
// its base chain, read from the chain's first destination; and the source a
// native restore reads its chain from, on the copy's destination
// (NativeRestore). It serves only objects the chain's verified manifests
// list, by bucket-relative key, and checks each against its manifest's size
// and SHA-256 while it streams: a reader never gets an object that is not
// the one signed.
type chainSource struct {
	r       blob.Reader
	objects map[string]chainObject
	log     *slog.Logger
	given   givenObjects
}

// chainObject is an object of the chain and where it is stored.
type chainObject struct {
	rec  ingest.ObjectRecord
	path string
}

// ClickHouse reads the base's .backup through it, and goes on with a read of
// it that broke off (ingest.ResumeSource).
var _ ingest.ResumeSource = (*chainSource)(nil)

// WholeObjects implements ingest.WholeSource.
func (*chainSource) WholeObjects() {}

// errChainObject: an object of the chain is not the one its manifest signed.
var errChainObject = errors.New("the stored object is not the one its signed manifest lists")

// newChainSource serves the loaded chain c from its first destination.
func newChainSource(c *nativeChain, log *slog.Logger) (*chainSource, error) {
	d := c.dests[0]
	r, ok := d.w.(blob.Reader)
	if !ok {
		return nil, fmt.Errorf("%s cannot be read", d.ref.Name)
	}
	dirs := make([]string, len(c.manifests))
	for i := range c.manifests {
		dirs[i] = c.copies[i][d.ref.ID].dir
	}
	return newChainSourceOn(r, dirs, c.manifests, log)
}

// newChainSourceOn serves the verified manifests ms from r, each run's
// objects from its directory in dirs (as ms).
func newChainSourceOn(r blob.Reader, dirs []string, ms []NativeChainManifest, log *slog.Logger) (*chainSource, error) {
	s := &chainSource{r: r, objects: map[string]chainObject{}, log: log}
	for i, m := range ms {
		dir := dirs[i]
		for _, o := range m.Objects {
			rel, ok := strings.CutPrefix(o.Key, m.RunID+"/")
			if !ok {
				return nil, fmt.Errorf("object %s is not under run %s", o.Key, m.RunID)
			}
			s.objects[o.Key] = chainObject{rec: o, path: dir + "/" + rel}
		}
	}
	return s, nil
}

// Open implements ingest.Source.
func (s *chainSource) Open(ctx context.Context, key string) (io.ReadCloser, ingest.ObjectRecord, error) {
	return s.OpenAt(ctx, key, 0)
}

// OpenAt implements ingest.ResumeSource.
func (s *chainSource) OpenAt(ctx context.Context, key string, start int64) (io.ReadCloser, ingest.ObjectRecord, error) {
	obj, ok := s.objects[key]
	if !ok {
		return nil, ingest.ObjectRecord{}, fmt.Errorf("%s is not an object of the base chain: %w", key, fs.ErrNotExist)
	}
	given, err := s.given.from(key, obj.rec.Size, start)
	if err != nil {
		return nil, ingest.ObjectRecord{}, err
	}
	o, err := s.r.Open(ctx, obj.path)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			// The reader went away: the request's own end, which the
			// endpoint does not take for a failed source.
			return nil, ingest.ObjectRecord{}, fmt.Errorf("%s: %w", key, cerr)
		}
		// A signed object that cannot be read is the source's failure, not a
		// key that does not exist: not wrapped.
		return nil, ingest.ObjectRecord{}, fmt.Errorf("%s: %v", key, err)
	}
	if o.Size() != obj.rec.Size {
		_ = o.Close()
		s.log.Error("native backup: an object of the base chain does not match its signed manifest", "key", key,
			"stored_bytes", o.Size(), "signed_bytes", obj.rec.Size)
		return nil, ingest.ObjectRecord{}, fmt.Errorf("%s: %w (%d bytes stored, %d signed)", key, errChainObject, o.Size(), obj.rec.Size)
	}
	return newCheckedObject(o, obj.rec, start, given, s.log, nil), obj.rec, nil
}

// List implements ingest.Source: the chain's objects under prefix.
func (s *chainSource) List(_ context.Context, prefix string) ([]ingest.ObjectRecord, error) {
	var out []ingest.ObjectRecord
	for k, o := range s.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, o.rec)
		}
	}
	slices.SortFunc(out, func(a, b ingest.ObjectRecord) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

// read returns an object of the chain whole, at most limit bytes
// (NativeManifestBase.Read).
func (s *chainSource) read(ctx context.Context, key string, limit int64) ([]byte, error) {
	rc, rec, err := s.Open(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	if rec.Size > limit {
		return nil, fmt.Errorf("%s is %d bytes, over %d", key, rec.Size, limit)
	}
	var b bytes.Buffer
	if _, err := io.Copy(&b, rc); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// nativeBlock is how much of a stored object a source reads and checks at
// once. Each is one request to the destination, and nothing of the block goes
// to ClickHouse before all of it is there: larger means fewer requests,
// smaller a shorter silence on a slow destination.
const nativeBlock = 512 << 10

// givenObjects is what a source, which lives as long as its ingest session,
// gave of its objects so far. It lets a read that broke off go on: ClickHouse
// keeps the bytes it got and asks for the rest, so the rest must come from
// the same object as those bytes, and that object must be the signed one.
// Checking the second read alone would miss an object that was altered only
// while it was read the first time.
//
// An object of one block is not in it: each read of it is checked whole
// before any of it is given.
type givenObjects struct {
	mu      sync.Mutex
	objects map[string]*givenObject
}

// givenObject is the one version of an object that every read of it gives:
// the SHA-256 of each block given so far, from the first on (64 bytes per MiB
// of the object), and the SHA-256 of all of them, which must be the signed
// one before the last block is given.
type givenObject struct {
	mu     sync.Mutex
	blocks [][sha256.Size]byte
	all    hash.Hash
	signed bool // the last block was read, and all is the signed SHA-256
}

// from returns what was given of the object key when a read of it may begin
// at start: at 0, or where an earlier read got to. Else the error wraps
// ingest.ErrNotResumable. It is nil for an object of one block.
func (g *givenObjects) from(key string, size, start int64) (*givenObject, error) {
	if start < 0 || start > 0 && start >= size {
		return nil, fmt.Errorf("%s from byte %d of %d: %w", clipKey(key), start, size, ingest.ErrNotResumable)
	}
	if size <= nativeBlock {
		return nil, nil
	}
	g.mu.Lock()
	o := g.objects[key]
	if o == nil && start == 0 {
		if g.objects == nil {
			g.objects = map[string]*givenObject{}
		}
		o = &givenObject{all: sha256.New()}
		g.objects[key] = o
	}
	g.mu.Unlock()
	if o == nil || start > o.end() {
		return nil, fmt.Errorf("%s from byte %d: %w", clipKey(key), start, ingest.ErrNotResumable)
	}
	return o, nil
}

// end is how far reads of the object got, in whole blocks.
func (o *givenObject) end() int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return int64(len(o.blocks)) * nativeBlock
}

// give reports whether block i may be given: it is the block i given before,
// or the next one; and, for the last block, all of them are the object whose
// SHA-256 is want.
func (o *givenObject) give(i int, block []byte, last bool, want string) bool {
	sum := sha256.Sum256(block)
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case i < len(o.blocks):
		if o.blocks[i] != sum {
			return false
		}
	case i == len(o.blocks):
		o.blocks = append(o.blocks, sum)
		_, _ = o.all.Write(block)
		if last {
			o.signed = hex.EncodeToString(o.all.Sum(nil)) == want
		}
	default:
		return false
	}
	return !last || o.signed
}

// checkedObject streams a stored object, from its start or from where an
// earlier read of it broke off, and checks it against the signed SHA-256. It
// reads block by block and holds the last block back until the whole object
// is checked: on a mismatch the read fails, so the reader never gets all of
// an object that is not the signed one (givenObjects).
type checkedObject struct {
	o         blob.Object
	key, want string
	size      int64
	next      int64 // where the next block begins
	skip      int64 // bytes of the next block that were not asked for
	buf       []byte
	rest      []byte       // what of the block in buf is not given yet
	given     *givenObject // nil for an object of one block
	log       *slog.Logger
	err       error
	// onFail, when set, is told the key of an object that did not match.
	onFail func(key string)
}

// newCheckedObject reads the object rec from o, from start on. given is what
// givenObjects.from returned for it.
func newCheckedObject(o blob.Object, rec ingest.ObjectRecord, start int64, given *givenObject, log *slog.Logger, onFail func(string)) *checkedObject {
	skip := start % nativeBlock
	return &checkedObject{o: o, key: rec.Key, want: rec.SHA256, size: rec.Size, next: start - skip, skip: skip, given: given, log: log, onFail: onFail}
}

func (c *checkedObject) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.rest) == 0 {
		if c.err == nil {
			c.err = c.block()
		}
		if c.err != nil {
			return 0, c.err
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

// block reads and checks the next block into rest; io.EOF after the last.
func (c *checkedObject) block() error {
	if c.next >= c.size && c.size > 0 {
		return io.EOF
	}
	n := min(c.size-c.next, nativeBlock)
	if c.buf == nil {
		c.buf = make([]byte, n)
	}
	b := c.buf[:n]
	if n > 0 {
		if got, err := c.o.ReadAt(b, c.next); int64(got) < n {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
	}
	last := c.next+n == c.size
	var ok bool
	if c.given == nil {
		sum := sha256.Sum256(b)
		ok = hex.EncodeToString(sum[:]) == c.want
	} else {
		ok = c.given.give(int(c.next/nativeBlock), b, last, c.want)
	}
	if !ok {
		return c.fail()
	}
	if n == 0 {
		return io.EOF
	}
	c.next += n
	c.rest, c.skip = b[c.skip:], 0
	return nil
}

func (c *checkedObject) fail() error {
	c.log.Error("native: an object of the chain does not match its signed manifest", "key", c.key)
	if c.onFail != nil {
		c.onFail(c.key)
	}
	return fmt.Errorf("%s: %w", c.key, errChainObject)
}

func (c *checkedObject) Close() error { return c.o.Close() }
