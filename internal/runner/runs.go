package runner

import (
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/runner/docker"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
)

// Bounds of a run's start and its watch.
const (
	pullTimeout   = 10 * time.Minute
	readyTimeout  = 5 * time.Minute
	pollEvery     = 15 * time.Second
	readyEvery    = 500 * time.Millisecond
	removeTimeout = 2 * time.Minute
	dockerTimeout = 10 * time.Second
	// The free disk after a removal is final when settleQuiet readings in a
	// row, settleEvery apart, grew it by no more than settleGrowth in all,
	// or after settleTimeout.
	settleEvery   = 250 * time.Millisecond
	settleTimeout = 10 * time.Second
	settleQuiet   = 4
	settleGrowth  = 16 << 20
	// diskReserve is the free space a run leaves on top of its disk bound.
	diskReserve = runnerwire.DiskReserve
	// dataDirReserve is the free space a start needs in the data dir, for
	// the run's sockets, secrets and templates.
	dataDirReserve = 64 << 20
	labelRun       = "olympos.run"
	labelRunner    = "olympos.runner"
	// volumeFile is the file in a run's dir that records the name of its
	// start's volume: a later process finds the volume by it.
	volumeFile = "volume"
)

// dockerAPI is what Runs needs of the Docker Engine (docker.Client).
type dockerAPI interface {
	Info(ctx context.Context) (docker.Info, error)
	Pull(ctx context.Context, image string) error
	ImageExists(ctx context.Context, image string) (bool, error)
	ImageVolumes(ctx context.Context, image string) ([]string, error)
	VolumeExists(ctx context.Context, name string) (bool, error)
	ContainerMounts(ctx context.Context, id string) ([]docker.Mount, error)
	VolumeCreate(ctx context.Context, name string, sizeBytes int64, labels map[string]string) error
	VolumeRemove(ctx context.Context, name string) error
	ListVolumesByLabel(ctx context.Context, key string) ([]docker.Volume, error)
	Create(ctx context.Context, name string, s docker.ContainerSpec) (string, error)
	Start(ctx context.Context, id string) error
	Inspect(ctx context.Context, id string) (docker.State, error)
	Remove(ctx context.Context, id string) error
	ListByLabel(ctx context.Context, key string) ([]docker.Listed, error)
}

// stage is how far a start got. Each is set before its step, so a step
// that failed half-way is undone too.
type stage int

const (
	madeNothing stage = iota
	madeDir
	madeVolume
	madeDB
	madeRelay
)

type runState string

const (
	stateStarting runState = "starting"
	stateReady    runState = "ready"
	stateStopping runState = "stopping"
)

// run is one throwaway server.
type run struct {
	id       string
	gen, seq uint64 // the stream and the StartServer seq it came with
	engine   string
	paths    docker.RunPaths
	state    runState
	made     stage // what the start got to: finish removes that much
	cancel   context.CancelFunc
	ingest   net.Listener
	// stopSends are the streams that asked to remove the run: each gets a
	// ServerRemoved once it is gone.
	stopSends []func(*pb.RunnerMessage) error
	// volume is the start's volume (docker.NewVolumeName), as its run dir
	// records it; "" when nothing records it.
	volume string
}

func dbName(runID string) string    { return "olympos-db-" + runID }
func relayName(runID string) string { return "olympos-relay-" + runID }

// Runs starts, watches and removes the restore servers (RunHandler). Long
// work runs on goroutines owned by Runs; Close cancels and waits for them.
// A run's containers outlive the process: a restarted runner finds them,
// reports them in its hello and removes only what the server's
// ReconcileList no longer has.
type Runs struct {
	cfg      Config
	docker   dockerAPI
	runnerID string
	log      *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu   sync.Mutex
	runs map[string]*run
	gen  uint64 // +1 per Hello: one per stream

	// The quota self-test (runs_host.go): its result once known, the
	// attempt in progress (closed when it ends), and when the last attempt
	// that could not finish ended.
	quotaMu       sync.Mutex
	quotaKnown    bool
	quotaOK       bool
	quotaRun      chan struct{}
	quotaFailedAt time.Time
	// capacityDue says that a capacity report should go out now.
	capacityDue chan struct{}
	sweepMu     sync.Mutex

	// Test seams.
	pullTimeout, readyTimeout  time.Duration
	pollEvery, readyEvery      time.Duration
	settleEvery, settleTimeout time.Duration
	freeDisk                   func(path string) (int64, error)
	grant                      func(ctx context.Context, path string, uids []int, perm string) error
	probe                      func(ctx context.Context, engine, sock string) error
	quotaTest                  func(ctx context.Context) (bool, error)                       // nil: quotaSelfTest
	volumeFull                 func(ctx context.Context, runID, volume string) (bool, error) // nil: volumeAtQuotaCheck
	quotaRetry                 time.Duration
	relayBinary                string
	newVolume                  func(runID string) (string, error)
}

// NewRuns returns the runs of the runner runnerID on the Docker daemon d.
// The relay is the runner's own executable.
func NewRuns(cfg Config, d dockerAPI, runnerID string, log *slog.Logger) *Runs {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Runs{
		cfg: cfg, docker: d, runnerID: runnerID, log: log, ctx: ctx, cancel: cancel,
		runs: map[string]*run{}, capacityDue: make(chan struct{}, 1),
		pullTimeout: pullTimeout, readyTimeout: readyTimeout, pollEvery: pollEvery, readyEvery: readyEvery,
		settleEvery: settleEvery, settleTimeout: settleTimeout,
		freeDisk: statfsFree, grant: setfacl, probe: probeEngine, quotaRetry: quotaRetryEvery,
		newVolume: docker.NewVolumeName,
	}
	if exe, err := os.Executable(); err == nil {
		r.relayBinary = exe
	}
	return r
}

// SetRelayBinary sets the binary the relay containers run, before the
// first StartServer. It is the runner's own executable by default; a
// process that is not olympos-runner (a test of the whole path) points it
// at one.
func (r *Runs) SetRelayBinary(path string) { r.relayBinary = path }

// Close cancels the work in progress and waits for it. The servers stay:
// the next process takes them over.
func (r *Runs) Close() {
	r.cancel()
	r.wg.Wait()
}

func (r *Runs) dockerCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, dockerTimeout)
}

// Hello starts a new stream: a new generation, whose ReconcileList seqs
// start again, as the server's seq counter does. It reports Docker, the quota self-test's result so far
// (false while it runs: Hello never waits for it, and starts it if it is
// due) and the runs this runner has.
func (r *Runs) Hello(ctx context.Context) (*pb.RunnerHello, error) {
	r.mu.Lock()
	r.gen++
	r.mu.Unlock()
	h := &pb.RunnerHello{Arch: runtime.GOARCH, Cpus: int32(runtime.NumCPU())}
	ictx, cancel := r.dockerCtx(ctx)
	info, err := r.docker.Info(ictx)
	cancel()
	if err != nil {
		if errors.Is(err, fs.ErrPermission) || strings.Contains(err.Error(), "permission denied") {
			r.log.Warn("cannot reach Docker: permission denied on the Docker socket; add the runner to the docker group: usermod -aG docker olympos-runner && systemctl restart olympos-runner", "err", err)
		} else {
			r.log.Warn("cannot reach Docker", "err", err)
		}
	} else {
		h.DockerVersion, h.Cpus, h.MemoryBytes, h.DockerUserns = info.ServerVersion, int32(info.NCPU), info.MemTotal, info.UsernsRemap
		r.StartQuotaTest()
		h.QuotaOk = r.quotaNow()
	}
	h.FreeDiskBytes = r.free(info)
	h.RunIds = r.runIDs(ctx)
	return h, nil
}

// Capacity reports the free disk of the runs, the VM's memory and the
// quota self-test's result so far; it starts the self-test if it is due.
func (r *Runs) Capacity(ctx context.Context) (*pb.RunnerCapacity, error) {
	ictx, cancel := r.dockerCtx(ctx)
	defer cancel()
	info, err := r.docker.Info(ictx)
	if err != nil {
		return nil, err
	}
	r.StartQuotaTest()
	return &pb.RunnerCapacity{FreeDiskBytes: r.free(info), MemoryBytes: info.MemTotal, QuotaOk: r.quotaNow()}, nil
}

// CapacityChanged receives when a capacity report should go out at once:
// the quota self-test has ended.
func (r *Runs) CapacityChanged() <-chan struct{} { return r.capacityDue }

// runIDs are the runs with containers plus those in memory.
func (r *Runs) runIDs(ctx context.Context) []string {
	ids := map[string]bool{}
	lctx, cancel := r.dockerCtx(ctx)
	listed, err := r.docker.ListByLabel(lctx, labelRun)
	cancel()
	if err != nil {
		r.log.Warn("cannot list the runs' containers", "err", err)
	}
	for _, c := range listed {
		if id := c.Labels[labelRun]; validRunID(id) {
			ids[id] = true
		}
	}
	r.mu.Lock()
	for id := range r.runs {
		ids[id] = true
	}
	r.mu.Unlock()
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// Handle dispatches a server message; the work runs on its own goroutine.
func (r *Runs) Handle(ctx context.Context, priv hpke.PrivateKey, m *pb.ServerRunnerMessage, send func(*pb.RunnerMessage) error) {
	switch v := m.GetMsg().(type) {
	case *pb.ServerRunnerMessage_Reconcile:
		if v.Reconcile != nil {
			r.reconcile(v.Reconcile, send)
		}
	case *pb.ServerRunnerMessage_Start:
		if v.Start != nil {
			r.startServer(priv, v.Start, send)
		}
	case *pb.ServerRunnerMessage_Stop:
		if v.Stop != nil {
			r.stopServer(v.Stop.RunId, send)
		}
	case *pb.ServerRunnerMessage_OpenTunnel:
		if v.OpenTunnel != nil {
			r.openTunnel(ctx, v.OpenTunnel, send)
		}
	}
}

func (r *Runs) emit(send func(*pb.RunnerMessage) error, m *pb.RunnerMessage) {
	if err := send(m); err != nil {
		r.log.Debug("result not sent: its stream ended", "err", err)
	}
}

func failed(runID, code string) *pb.RunnerMessage {
	return &pb.RunnerMessage{Msg: &pb.RunnerMessage_Failed{Failed: &pb.ServerFailed{RunId: runID, Code: code}}}
}

// removed is the answer to a removal that ended with err. Once the run is
// gone it says the free disk: the server may place the next test before the
// next capacity report, and must not use one made while the volume was
// there.
func (r *Runs) removed(runID string, err error) *pb.RunnerMessage {
	m := &pb.ServerRemoved{RunId: runID}
	if err != nil {
		m.ErrorCode = "remove_failed"
	} else {
		m.FreeDiskBytes = r.freeSettled()
	}
	return &pb.RunnerMessage{Msg: &pb.RunnerMessage_Removed{Removed: m}}
}

// startServer checks what it can without Docker and starts the run's
// goroutine.
func (r *Runs) startServer(priv hpke.PrivateKey, st *pb.StartServer, send func(*pb.RunnerMessage) error) {
	id := st.RunId
	if reason := r.validate(st); reason != "" {
		r.log.Warn("StartServer refused", "run_id", id, "reason", reason)
		r.emit(send, failed(id, "invalid_request"))
		return
	}
	r.mu.Lock()
	if _, ok := r.runs[id]; ok {
		r.mu.Unlock()
		r.log.Warn("StartServer for a run that exists; ignored", "run_id", id)
		return
	}
	ctx, cancel := context.WithCancel(r.ctx)
	rn := &run{id: id, gen: r.gen, seq: st.Seq, engine: st.Engine, paths: r.paths(id), state: stateStarting, cancel: cancel}
	r.runs[id] = rn
	r.mu.Unlock()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		code := r.startRun(ctx, rn, priv, st)
		r.mu.Lock()
		ready := code == "" && rn.state == stateStarting
		if ready {
			rn.state = stateReady
		}
		r.mu.Unlock()
		if ready {
			r.log.Info("restore server ready", "run_id", id, "engine", rn.engine)
			r.emit(send, &pb.RunnerMessage{Msg: &pb.RunnerMessage_Ready{Ready: &pb.ServerReady{RunId: id}}})
			code = r.watch(ctx, rn)
		}
		r.finish(rn, code, send)
	}()
}

func (r *Runs) paths(runID string) docker.RunPaths {
	dir := filepath.Join(r.cfg.DataDir, runID)
	return docker.RunPaths{Dir: dir, SecretsDir: filepath.Join(dir, "secrets"), SocketDir: filepath.Join(dir, "sock"), RelayBinary: r.relayBinary}
}

// startRun makes the run's files, volume and containers and waits until
// the database answers. It returns "" when ready, else a ServerFailed code.
func (r *Runs) startRun(ctx context.Context, rn *run, priv hpke.PrivateKey, st *pb.StartServer) string {
	id, lim := rn.id, st.Limits
	fail := func(code, msg string, err error) string {
		if ctx.Err() == nil {
			r.log.Warn("restore server failed", "run_id", id, "code", code, "step", msg, "err", err)
		}
		return code
	}
	ictx, cancel := r.dockerCtx(ctx)
	info, err := r.docker.Info(ictx)
	cancel()
	if err != nil {
		return fail("internal", "docker info", err)
	}
	share := r.cfg.Share
	if float64(lim.MemoryBytes) > share*float64(info.MemTotal) || float64(lim.NanoCpus) > share*float64(info.NCPU)*1e9 {
		return fail("invalid_request", "limits above the runs' share of the VM", nil)
	}
	if !info.UsernsRemap {
		return fail("docker_not_isolated", "docker does not remap users", nil)
	}
	// Known, or waited for if it runs (or is due).
	if !r.ensureQuota(ctx) {
		return fail("docker_no_quota", "docker enforces no volume quota", nil)
	}
	if free := r.free(info); free < lim.DiskBytes+diskReserve {
		return fail("no_space", fmt.Sprintf("free %d bytes, need %d", free, lim.DiskBytes+diskReserve), nil)
	}
	if free := r.freeAt(r.cfg.DataDir); free < dataDirReserve {
		return fail("no_space", fmt.Sprintf("free %d bytes in the data dir, need %d", free, dataDirReserve), nil)
	}
	base, err := remapBase(info)
	if err != nil {
		return fail("docker_not_isolated", "remapped root uid", err)
	}
	pw, err := runnerwire.OpenPassword(priv, id, r.runnerID, st.Credentials.Enc, st.Credentials.Ciphertext)
	if err != nil {
		return fail("invalid_request", "open credentials", err)
	}
	rn.made = madeDir
	err = r.prepare(ctx, rn, st, pw, base)
	clear(pw)
	if err != nil {
		return fail("internal", "run directory", err)
	}
	if r.relayBinary == "" {
		return fail("internal", "relay binary", errors.New("os.Executable failed"))
	}
	pctx, cancel := context.WithTimeout(ctx, r.pullTimeout)
	err = r.docker.Pull(pctx, st.Image)
	cancel()
	if err != nil {
		return fail("image_pull", "pull", err)
	}
	// A volume the image declares outside the run's volume would be an
	// anonymous one, with no quota.
	ictx, cancel = r.dockerCtx(ctx)
	declared, err := r.docker.ImageVolumes(ictx, st.Image)
	cancel()
	if err != nil {
		return fail("internal", "inspect the image", err)
	}
	if bad := docker.ForeignVolumes(st.Engine, declared); len(bad) > 0 {
		return fail("image_unsupported", fmt.Sprintf("the image declares a volume other than the test's disk, where data would have no quota: %s; "+
			"an approved image must declare no volume but %s", strings.Join(bad, ", "), runnerwire.DataPath(st.Engine)), nil)
	}
	// The runner names the volume, at random: a name Docker had before
	// would have no quota, and the server's seq repeats across streams.
	vol, err := r.newVolume(id)
	if err != nil {
		return fail("internal", "volume name", err)
	}
	ictx, cancel = r.dockerCtx(ctx)
	taken, err := r.docker.VolumeExists(ictx, vol)
	cancel()
	switch {
	case err != nil:
		return fail("internal", "look up the volume's name", err)
	case taken:
		return fail("internal", "volume "+vol+" exists already, and a volume name is never used twice", nil)
	}
	if err := writeExclusive(filepath.Join(rn.paths.Dir, volumeFile), []byte(vol), 0o600); err != nil {
		return fail("internal", "record the volume's name", err)
	}
	rn.volume, rn.made = vol, madeVolume
	if err := r.docker.VolumeCreate(ctx, vol, lim.DiskBytes,
		map[string]string{labelRun: id, labelRunner: r.runnerID}); err != nil {
		return fail("internal", "volume", err)
	}
	req := docker.StartRequest{RunID: id, RunnerID: r.runnerID, Volume: vol, Engine: st.Engine, Image: st.Image,
		MemoryBytes: lim.MemoryBytes, NanoCPUs: lim.NanoCpus, DiskBytes: lim.DiskBytes, RootfsBytes: r.cfg.RootfsBytes}
	if len(st.IngestCaPem) > 0 {
		req.IngestHost, req.IngestPort = r.cfg.Ingest.Host, r.cfg.Ingest.Port
	}
	dbSpec, err := docker.DatabaseSpec(req, rn.paths)
	if err != nil {
		return fail("internal", "database spec", err)
	}
	rn.made = madeDB
	dbID, err := r.docker.Create(ctx, dbName(id), dbSpec)
	if err != nil {
		return fail("internal", "database container", err)
	}
	// Whatever the image said: a volume Docker added (an image's VOLUME
	// that no mount covers) is anonymous, with no quota.
	ictx, cancel = r.dockerCtx(ctx)
	mounts, err := r.docker.ContainerMounts(ictx, dbID)
	cancel()
	if err != nil {
		return fail("internal", "inspect the database container", err)
	}
	if extra := foreignMounts(mounts, vol); len(extra) > 0 {
		return fail("image_unsupported", "the database container mounts a volume that is not the test's disk, where data would have no quota: "+
			strings.Join(extra, ", ")+"; an approved image must declare no volume other than "+runnerwire.DataPath(st.Engine), nil)
	}
	if err := r.docker.Start(ctx, dbID); err != nil {
		return fail("internal", "database container", err)
	}
	relaySpec, err := docker.RelaySpec(req, rn.paths, dbID)
	if err != nil {
		return fail("internal", "relay spec", err)
	}
	rn.made = madeRelay
	relayID, err := r.docker.Create(ctx, relayName(id), relaySpec)
	if err == nil {
		err = r.docker.Start(ctx, relayID)
	}
	if err != nil {
		return fail("internal", "relay container", err)
	}
	return r.waitReady(ctx, rn)
}

// waitReady waits until db.sock accepts a connection and the engine
// answers, within readyTimeout.
func (r *Runs) waitReady(ctx context.Context, rn *run) string {
	tctx, cancel := context.WithTimeout(ctx, r.readyTimeout)
	defer cancel()
	sock := filepath.Join(rn.paths.SocketDir, "db.sock")
	var last error
	for {
		if st, err := r.docker.Inspect(tctx, dbName(rn.id)); err == nil && !st.Running {
			r.log.Warn("restore server exited while starting", "run_id", rn.id, "exit_code", st.ExitCode, "oom_killed", st.OOMKilled)
			return r.exitCode(ctx, rn, dbName(rn.id), st)
		}
		if last = r.probe(tctx, rn.engine, sock); last == nil {
			return ""
		}
		select {
		case <-tctx.Done():
			if ctx.Err() == nil {
				r.log.Warn("restore server not ready", "run_id", rn.id, "err", last)
			}
			return "not_ready"
		case <-time.After(r.readyEvery):
		}
	}
}

// watch inspects the run's containers every pollEvery until ctx ends ("")
// or one is gone or not running (exitCode: disk_full, oom_killed or
// container_exited).
func (r *Runs) watch(ctx context.Context, rn *run) string {
	t := time.NewTicker(r.pollEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ""
		case <-t.C:
		}
		for _, name := range []string{dbName(rn.id), relayName(rn.id)} {
			ictx, cancel := r.dockerCtx(ctx)
			st, err := r.docker.Inspect(ictx, name)
			cancel()
			if ctx.Err() != nil {
				return ""
			}
			if err != nil && !docker.IsNotFound(err) {
				r.log.Debug("cannot inspect a restore container", "run_id", rn.id, "err", err)
				continue
			}
			if err != nil || !st.Running {
				r.log.Warn("restore container exited", "run_id", rn.id, "container", name, "exit_code", st.ExitCode, "oom_killed", st.OOMKilled)
				return r.exitCode(ctx, rn, name, st)
			}
		}
	}
}

// finish ends a run: its resources go, then ServerFailed{code} on the
// stream it started on (unless it was asked to stop) and ServerRemoved to
// each stream that asked. When the process is stopping the run stays.
func (r *Runs) finish(rn *run, code string, send func(*pb.RunnerMessage) error) {
	rn.cancel()
	if r.ctx.Err() != nil {
		if rn.ingest != nil {
			rn.ingest.Close()
		}
		return
	}
	err := r.removeRun(rn.id, rn.ingest, rn.made, rn.volume)
	if err != nil {
		r.log.Warn("cannot remove a restore server", "run_id", rn.id, "err", err)
	}
	r.mu.Lock()
	if r.runs[rn.id] == rn {
		delete(r.runs, rn.id)
	}
	stopping, sends := rn.state == stateStopping, rn.stopSends
	r.mu.Unlock()
	if !stopping {
		r.emit(send, failed(rn.id, code))
	}
	if len(sends) > 0 {
		m := r.removed(rn.id, err)
		for _, s := range sends {
			r.emit(s, m)
		}
	}
}

// removeRun removes the relay, the database, the volumes and the run dir,
// as far as made says they were made. The volumes are the run's on the
// daemon by label and name (runVolumes: every start's, and the name from
// before volumes were named per start), volume, the start's own, if it is
// set, and the one its run dir records. The dir goes only when everything
// else did: it is the sweep's marker of a run that is not fully removed.
func (r *Runs) removeRun(runID string, ingest net.Listener, made stage, volume string) error {
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
	defer cancel()
	if ingest != nil {
		ingest.Close()
	}
	var errs []error
	if made >= madeRelay {
		errs = append(errs, r.docker.Remove(ctx, relayName(runID)))
	}
	if made >= madeDB {
		errs = append(errs, r.docker.Remove(ctx, dbName(runID)))
	}
	if made >= madeVolume {
		// A disk check left behind (the runner was killed during it) mounts
		// the volume, which Docker would not remove while it is there.
		errs = append(errs, r.docker.Remove(ctx, diskCheckName(runID)))
		vols, err := r.runVolumes(ctx, runID)
		errs = append(errs, err)
		for _, v := range []string{volume, r.recordedVolume(runID)} {
			if v != "" && !slices.Contains(vols, v) {
				vols = append(vols, v)
			}
		}
		for _, v := range vols {
			errs = append(errs, r.docker.VolumeRemove(ctx, v))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if made >= madeDir {
		return os.RemoveAll(filepath.Join(r.cfg.DataDir, runID))
	}
	return nil
}

// stopLocked asks a run's goroutine to remove it; send gets the
// ServerRemoved. r.mu is held.
func (r *Runs) stopLocked(rn *run, send func(*pb.RunnerMessage) error) {
	rn.stopSends = append(rn.stopSends, send)
	if rn.state != stateStopping {
		rn.state = stateStopping
		rn.cancel()
	}
}

func (r *Runs) stopServer(runID string, send func(*pb.RunnerMessage) error) {
	if !validRunID(runID) {
		// Nothing to remove, on the stream's own goroutine: no free disk.
		r.emit(send, &pb.RunnerMessage{Msg: &pb.RunnerMessage_Removed{Removed: &pb.ServerRemoved{RunId: runID}}})
		return
	}
	r.mu.Lock()
	if rn := r.runs[runID]; rn != nil {
		r.stopLocked(rn, send)
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	// Not ours in memory: remove whatever is left of it.
	r.wg.Go(func() { r.emit(send, r.removed(runID, r.removeRun(runID, nil, madeRelay, ""))) })
}

// reconcile applies a ReconcileList: a run the server no longer has goes,
// unless this stream started it after the list. Containers and run dirs
// of runs not in memory are swept on a goroutine; a listed one is adopted.
func (r *Runs) reconcile(l *pb.ReconcileList, send func(*pb.RunnerMessage) error) {
	keep := map[string]bool{}
	for _, id := range l.RunIds {
		keep[id] = true
	}
	r.mu.Lock()
	gen := r.gen
	for id, rn := range r.runs {
		if keep[id] || rn.gen == gen && rn.seq > l.Seq {
			continue
		}
		r.log.Info("removing a run the server no longer has", "run_id", id)
		r.stopLocked(rn, send)
	}
	r.mu.Unlock()
	r.wg.Go(func() { r.sweep(gen, keep, send) })
}

// sweep removes the labelled containers and volumes and the run dirs of
// runs that are neither in memory nor in the list, and adopts listed ones.
// It runs only from reconcile, for a ReconcileList the server sent: that
// is what guarantees that nothing is removed before a list arrives.
func (r *Runs) sweep(gen uint64, keep map[string]bool, send func(*pb.RunnerMessage) error) {
	r.sweepMu.Lock()
	defer r.sweepMu.Unlock()
	lctx, cancel := r.dockerCtx(r.ctx)
	listed, err := r.docker.ListByLabel(lctx, labelRun)
	cancel()
	if err != nil {
		r.log.Warn("cannot list the runs' containers", "err", err)
		return
	}
	found := map[string]bool{} // run id -> has a database container
	for _, c := range listed {
		id := c.Labels[labelRun]
		if !validRunID(id) {
			r.log.Warn("container with an invalid run label left alone", "container", c.Name)
			continue
		}
		found[id] = found[id] || c.Name == dbName(id)
	}
	lctx, cancel = r.dockerCtx(r.ctx)
	vols, err := r.docker.ListVolumesByLabel(lctx, labelRun)
	cancel()
	if err != nil {
		r.log.Warn("cannot list the runs' volumes", "err", err)
		return
	}
	for _, v := range vols {
		// Only a run's own volume names: removeRun removes those.
		if id := v.Labels[labelRun]; validRunID(id) && docker.IsRunVolume(v.Name, id) {
			if _, ok := found[id]; !ok {
				found[id] = false
			}
		} else {
			r.log.Warn("a labelled volume that is not a run's volume left alone", "volume", v.Name)
		}
	}
	entries, _ := os.ReadDir(r.cfg.DataDir)
	for _, e := range entries {
		if id := e.Name(); e.IsDir() && validRunID(id) && !found[id] {
			found[id] = false
		}
	}
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	// The listed runs first: their tunnels wait for it, and a removal takes
	// a while.
	slices.SortFunc(ids, func(a, b string) int {
		if ka, kb := keep[a] && found[a], keep[b] && found[b]; ka != kb {
			if ka {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	for _, id := range ids {
		r.mu.Lock()
		_, known := r.runs[id]
		// A newer stream's list decides from now on.
		stale := r.gen != gen || r.ctx.Err() != nil
		adopt := !known && !stale && keep[id] && found[id]
		if adopt {
			r.adoptLocked(id, send)
		}
		r.mu.Unlock()
		if known || stale || adopt {
			continue
		}
		err := r.removeRun(id, nil, madeRelay, "")
		if err != nil {
			r.log.Warn("cannot remove a leftover run", "run_id", id, "err", err)
		}
		if keep[id] {
			// Listed, but its database is gone.
			r.emit(send, failed(id, "container_exited"))
		} else {
			r.log.Info("removed a leftover run", "run_id", id)
			r.emit(send, r.removed(id, err))
		}
	}
}

// adoptLocked takes over a listed run that an earlier process started: it
// is watched again and its tunnels work. r.mu is held.
func (r *Runs) adoptLocked(id string, send func(*pb.RunnerMessage) error) {
	ctx, cancel := context.WithCancel(r.ctx)
	rn := &run{id: id, gen: r.gen, engine: "postgresql", paths: r.paths(id), state: stateReady, made: madeRelay, cancel: cancel,
		volume: r.recordedVolume(id)}
	if exists(filepath.Join(rn.paths.Dir, "config.d")) {
		rn.engine = "clickhouse"
	}
	if r.cfg.Ingest != nil && exists(filepath.Join(rn.paths.Dir, "config.d", "olympos-ingest.xml")) {
		if err := r.serveIngest(ctx, rn); err != nil {
			r.log.Warn("cannot serve ingest.sock of an adopted run", "run_id", id, "err", err)
		}
	}
	r.runs[id] = rn
	r.log.Info("took over a restore server", "run_id", id)
	r.wg.Go(func() { r.finish(rn, r.watch(ctx, rn), send) })
}

// runVolumes are the run's volumes on the daemon: those with its label
// and one of its names (docker.IsRunVolume), sorted.
func (r *Runs) runVolumes(ctx context.Context, runID string) ([]string, error) {
	vols, err := r.docker.ListVolumesByLabel(ctx, labelRun)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, v := range vols {
		if v.Labels[labelRun] == runID && docker.IsRunVolume(v.Name, runID) {
			out = append(out, v.Name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// foreignMounts are the volume mounts other than vol, as "<name> at <path>".
func foreignMounts(mounts []docker.Mount, vol string) []string {
	var out []string
	for _, m := range mounts {
		if m.Type == "volume" && m.Source != vol {
			out = append(out, m.Source+" at "+m.Target)
		}
	}
	return out
}

// recordedVolume is the volume name the run's dir records, "" when there
// is none, or what it holds is not a volume name of the run.
func (r *Runs) recordedVolume(runID string) string {
	b, err := os.ReadFile(filepath.Join(r.paths(runID).Dir, volumeFile))
	if err != nil || !docker.IsRunVolume(string(b), runID) {
		return ""
	}
	return string(b)
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// state is a run's state, "" for an unknown run.
func (r *Runs) state(runID string) runState {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rn := r.runs[runID]; rn != nil {
		return rn.state
	}
	return ""
}
