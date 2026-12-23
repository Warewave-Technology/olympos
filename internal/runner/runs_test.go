package runner

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/prototext"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/runner/docker"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/synthetic/spec"
	"github.com/Warewave-Technology/olympos/internal/tunnel"
)

const (
	pgImage = "postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"
	chImage = "clickhouse/clickhouse-server@sha256:0152dd511befe6a2c2ef53e930726179669b08116da78500b37c51c96ff5ee77"
)

// fakeDocker is a Docker daemon in memory. Container ids are "id-" + name;
// ops records the calls of the runs (the quota probe's calls go to probeOps).
type fakeDocker struct {
	mu         sync.Mutex
	info       docker.Info
	ops        []string
	probeOps   []string
	specs      []docker.ContainerSpec
	containers map[string]docker.Listed // by name
	state      map[string]docker.State  // by name
	volumes    map[string]int64
	volLabels  map[string]map[string]string
	images     map[string]bool // images on the daemon
	pull       func(ctx context.Context, image string) error
	removeErr  error
	// volumeRemoveFails fails that many VolumeRemove calls of the runs.
	volumeRemoveFails int
	probeExit         int
	// probeRemoveErr fails the Remove of the probes (the quota self-test,
	// the disk check): one left behind.
	probeRemoveErr error
	// mounts are the volumes each container mounts: Docker refuses to
	// remove a volume that a container mounts.
	mounts map[string][]string
	// imageVolumes are the volumes an image declares (VOLUME).
	imageVolumes map[string][]string
	// extraMounts are what the daemon adds to every database container
	// (an image's VOLUME that no mount covers).
	extraMounts []docker.Mount
	// mountsOf are each container's mounts, as ContainerMounts reports.
	mountsOf map[string][]docker.Mount
}

func (f *fakeDocker) ContainerMounts(_ context.Context, id string) ([]docker.Mount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.mountsOf[nameOf(id)]
	if !ok {
		return nil, errors.New("docker GET /containers/x/json: 404: No such container")
	}
	return slices.Clone(m), nil
}

func newFakeDocker() *fakeDocker {
	return &fakeDocker{
		info: docker.Info{ServerVersion: "29.1.3", UsernsRemap: true, MemTotal: 16 << 30, NCPU: 8,
			BackingFS: "xfs", RootDir: "/var/lib/docker/100000.100000"},
		containers: map[string]docker.Listed{}, state: map[string]docker.State{}, volumes: map[string]int64{},
		volLabels: map[string]map[string]string{}, images: map[string]bool{}, probeExit: 42, mounts: map[string][]string{},
	}
}

func isProbe(name string) bool { return strings.HasPrefix(name, "olympos-quota-") }

func (f *fakeDocker) record(name, op string) {
	if isProbe(name) {
		f.probeOps = append(f.probeOps, op)
	} else {
		f.ops = append(f.ops, op)
	}
}

func nameOf(id string) string { return strings.TrimPrefix(id, "id-") }

func (f *fakeDocker) Info(context.Context) (docker.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.info, nil
}

func (f *fakeDocker) Pull(ctx context.Context, image string) error {
	f.mu.Lock()
	pull := f.pull
	f.mu.Unlock()
	if pull != nil {
		if err := pull(ctx, image); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "pull "+image)
	return nil
}

func (f *fakeDocker) ImageExists(_ context.Context, image string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.images[image], nil
}

func (f *fakeDocker) ImageVolumes(_ context.Context, image string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.imageVolumes[image]), nil
}

func (f *fakeDocker) VolumeExists(_ context.Context, name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.volumes[name]
	return ok, nil
}

// runVolumes are the volumes labelled with the run, sorted.
func (f *fakeDocker) runVolumes(runID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for name, l := range f.volLabels {
		if l["olympos.run"] == runID {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func (f *fakeDocker) VolumeCreate(_ context.Context, name string, size int64, labels map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(name, fmt.Sprintf("volume-create %s %d", name, size))
	f.volumes[name] = size
	f.volLabels[name] = labels
	return nil
}

func (f *fakeDocker) VolumeRemove(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(name, "volume-remove "+name)
	if f.volumeRemoveFails > 0 && !isProbe(name) {
		f.volumeRemoveFails--
		return errors.New("volume is in use")
	}
	for c, vols := range f.mounts {
		if _, ok := f.containers[c]; ok && slices.Contains(vols, name) {
			return fmt.Errorf("remove %s: volume is in use - [%s]", name, c)
		}
	}
	delete(f.volumes, name)
	delete(f.volLabels, name)
	return nil
}

func (f *fakeDocker) ListVolumesByLabel(_ context.Context, key string) ([]docker.Volume, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []docker.Volume
	for name := range f.volumes {
		if l := f.volLabels[name]; l != nil {
			if _, ok := l[key]; ok {
				out = append(out, docker.Volume{Name: name, Labels: l})
			}
		}
	}
	return out, nil
}

func (f *fakeDocker) hasVolume(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.volumes[name]
	return ok
}

func (f *fakeDocker) Create(_ context.Context, name string, s docker.ContainerSpec) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(name, "create "+name)
	if _, ok := f.containers[name]; ok {
		return "", errors.New("name in use")
	}
	f.specs = append(f.specs, s)
	f.containers[name] = docker.Listed{ID: "id-" + name, Name: name, Labels: s.Labels}
	if f.mountsOf == nil {
		f.mountsOf = map[string][]docker.Mount{}
	}
	f.mountsOf[name] = slices.Clone(s.Mounts)
	if strings.HasPrefix(name, "olympos-db-") {
		f.mountsOf[name] = append(f.mountsOf[name], f.extraMounts...)
	}
	for _, m := range s.Mounts {
		if m.Type == "volume" {
			f.mounts[name] = append(f.mounts[name], m.Source)
		}
	}
	return "id-" + name, nil
}

func (f *fakeDocker) Start(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := nameOf(id)
	f.record(name, "start "+name)
	if isProbe(name) {
		f.state[name] = docker.State{ExitCode: f.probeExit}
	} else {
		f.state[name] = docker.State{Running: true}
	}
	return nil
}

func (f *fakeDocker) Inspect(_ context.Context, id string) (docker.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.state[nameOf(id)]
	if !ok {
		return docker.State{}, errors.New("docker GET /containers/x/json: 404: No such container")
	}
	return st, nil
}

func (f *fakeDocker) Remove(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := nameOf(id)
	f.record(name, "remove "+name)
	if f.removeErr != nil && !isProbe(name) {
		return f.removeErr
	}
	if f.probeRemoveErr != nil && isProbe(name) {
		return f.probeRemoveErr
	}
	delete(f.containers, name)
	delete(f.state, name)
	delete(f.mounts, name)
	return nil
}

func (f *fakeDocker) ListByLabel(_ context.Context, key string) ([]docker.Listed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []docker.Listed
	for _, c := range f.containers {
		if _, ok := c.Labels[key]; ok {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeDocker) opsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ops)
}

func (f *fakeDocker) setState(name string, st docker.State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state[name] = st
}

// addLeftover puts a run's containers, volume and directory in place, as a
// runner that restarted finds them.
func (f *fakeDocker) addLeftover(t *testing.T, r *Runs, runID string) {
	t.Helper()
	f.mu.Lock()
	for _, n := range []string{"olympos-db-" + runID, "olympos-relay-" + runID} {
		f.containers[n] = docker.Listed{ID: "id-" + n, Name: n, Labels: map[string]string{"olympos.run": runID, "olympos.runner": r.runnerID}}
		f.state[n] = docker.State{Running: true}
	}
	f.volumes[leftoverVolume(runID)] = 1 << 30
	f.volLabels[leftoverVolume(runID)] = map[string]string{"olympos.run": runID, "olympos.runner": r.runnerID}
	f.mu.Unlock()
	if err := os.MkdirAll(filepath.Join(r.cfg.DataDir, runID, "sock"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.cfg.DataDir, runID, "volume"), []byte(leftoverVolume(runID)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// leftoverVolume is the volume of a run that addLeftover puts in place.
func leftoverVolume(runID string) string { return "olympos-test-" + runID + "-a1a1a1a1a1a1a1a1" }

type grantCall struct {
	path string
	uids []int
	perm string
}

type testRuns struct {
	*Runs
	fd     *fakeDocker
	priv   hpke.PrivateKey
	out    chan *pb.RunnerMessage
	mu     sync.Mutex
	grants []grantCall
	// names are the volume names the starts of each run got.
	names map[string][]string
}

// vol is the volume name the run's latest start got.
func (tr *testRuns) vol(runID string) string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	n := tr.names[runID]
	if len(n) == 0 {
		return ""
	}
	return n[len(n)-1]
}

// shortTempDir is a temp dir with a short path: a Unix socket path is at
// most 104 bytes on macOS.
func shortTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "olr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newTestRuns(t *testing.T, fd *fakeDocker, log *slog.Logger) *testRuns {
	t.Helper()
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(shortTempDir(t), "runs")
	if log == nil {
		log = discardLog()
	}
	priv, err := spec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tr := &testRuns{fd: fd, priv: priv, out: make(chan *pb.RunnerMessage, 64), names: map[string][]string{}}
	r := NewRuns(cfg, fd, uuid.NewString(), log)
	r.newVolume = func(runID string) (string, error) {
		n, err := docker.NewVolumeName(runID)
		tr.mu.Lock()
		tr.names[runID] = append(tr.names[runID], n)
		tr.mu.Unlock()
		return n, err
	}
	r.freeDisk = func(string) (int64, error) { return 100 << 30, nil }
	r.grant = func(_ context.Context, path string, uids []int, perm string) error {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		tr.grants = append(tr.grants, grantCall{path, slices.Clone(uids), perm})
		return nil
	}
	r.probe = func(context.Context, string, string) error { return nil }
	r.quotaTest = func(context.Context) (bool, error) { return true, nil }
	r.volumeFull = func(context.Context, string, string) (bool, error) { return false, nil }
	r.relayBinary = "/usr/bin/olympos-runner"
	r.pollEvery = 20 * time.Millisecond
	r.readyEvery = 5 * time.Millisecond
	r.settleEvery = 5 * time.Millisecond
	tr.Runs = r
	t.Cleanup(r.Close)
	return tr
}

func (tr *testRuns) send(m *pb.RunnerMessage) error {
	tr.out <- m
	return nil
}

func (tr *testRuns) hello(t *testing.T) *pb.RunnerHello {
	t.Helper()
	h, err := tr.Hello(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// waitQuota waits for the quota self-test that runs, if any.
func (tr *testRuns) waitQuota(t *testing.T) {
	t.Helper()
	tr.quotaMu.Lock()
	done := tr.quotaRun
	tr.quotaMu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the quota self-test did not end")
	}
}

func (tr *testRuns) handle(m *pb.ServerRunnerMessage) {
	tr.Handle(context.Background(), tr.priv, m, tr.send)
}

func (tr *testRuns) next(t *testing.T) *pb.RunnerMessage {
	t.Helper()
	select {
	case m := <-tr.out:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("no message from the runs")
		return nil
	}
}

func (tr *testRuns) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case m := <-tr.out:
		t.Fatalf("unexpected message %v", m)
	case <-time.After(d):
	}
}

type startOpt func(*pb.StartServer)

func (tr *testRuns) start(t *testing.T, runID string, seq uint64, engine string, pw string, opts ...startOpt) *pb.ServerRunnerMessage {
	t.Helper()
	enc, ct, err := runnerwire.SealPassword(tr.priv.PublicKey().Bytes(), runID, tr.runnerID, []byte(pw))
	if err != nil {
		t.Fatal(err)
	}
	img := pgImage
	if engine == "clickhouse" {
		img = chImage
	}
	st := &pb.StartServer{RunId: runID, Seq: seq, Engine: engine, Image: img,
		Limits:      &pb.ServerLimits{MemoryBytes: 1 << 30, NanoCpus: 1e9, DiskBytes: 5 << 30},
		Credentials: &pb.SealedCredentials{Enc: enc, Ciphertext: ct}}
	for _, o := range opts {
		o(st)
	}
	return &pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Start{Start: st}}
}

func stopMsg(runID string) *pb.ServerRunnerMessage {
	return &pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Stop{Stop: &pb.StopServer{RunId: runID}}}
}

func listMsg(seq uint64, ids ...string) *pb.ServerRunnerMessage {
	return &pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Reconcile{Reconcile: &pb.ReconcileList{Seq: seq, RunIds: ids}}}
}

func wantReady(t *testing.T, m *pb.RunnerMessage, runID string) {
	t.Helper()
	if m.GetReady().GetRunId() != runID {
		t.Fatalf("want ServerReady{%s}, got %v", runID, m)
	}
}

func wantFailed(t *testing.T, m *pb.RunnerMessage, runID, code string) {
	t.Helper()
	if f := m.GetFailed(); f == nil || f.RunId != runID || f.Code != code {
		t.Fatalf("want ServerFailed{%s, %s}, got %v", runID, code, m)
	}
}

func wantRemoved(t *testing.T, m *pb.RunnerMessage, runID, code string) {
	t.Helper()
	if r := m.GetRemoved(); r == nil || r.RunId != runID || r.ErrorCode != code {
		t.Fatalf("want ServerRemoved{%s, %q}, got %v", runID, code, m)
	}
}

func countPrefix(ops []string, prefix string) int {
	n := 0
	for _, o := range ops {
		if strings.HasPrefix(o, prefix) {
			n++
		}
	}
	return n
}

func TestStartServerHappyPath(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw-happy"))
	wantReady(t, tr.next(t), id)

	want := []string{
		"pull " + pgImage,
		fmt.Sprintf("volume-create %s %d", tr.vol(id), int64(5<<30)),
		"create olympos-db-" + id, "start olympos-db-" + id,
		"create olympos-relay-" + id, "start olympos-relay-" + id,
	}
	if got := tr.fd.opsSnapshot(); !slices.Equal(got, want) {
		t.Fatalf("calls\n got %q\nwant %q", got, want)
	}
	// The password is a file, 0400, readable by the remapped container root.
	pwFile := filepath.Join(tr.cfg.DataDir, id, "secrets", "password")
	b, err := os.ReadFile(pwFile)
	if err != nil || string(b) != "pw-happy" {
		t.Fatalf("password file %q %v", b, err)
	}
	if fi, _ := os.Stat(pwFile); fi.Mode().Perm() != 0o400 {
		t.Errorf("password file mode %v", fi.Mode())
	}
	if fi, _ := os.Stat(filepath.Join(tr.cfg.DataDir, id)); fi.Mode().Perm() != 0o750 {
		t.Errorf("run dir mode %v", fi.Mode())
	}
	tr.mu.Lock()
	grants := slices.Clone(tr.grants)
	tr.mu.Unlock()
	granted := func(path string, uid int, perm string) bool {
		for _, g := range grants {
			if g.path == path && slices.Contains(g.uids, uid) && g.perm == perm {
				return true
			}
		}
		return false
	}
	if !granted(pwFile, 100000, "r") || !granted(filepath.Join(tr.cfg.DataDir, id, "secrets"), 100000, "rx") ||
		!granted(filepath.Join(tr.cfg.DataDir, id, "sock"), 100000, "rwx") {
		t.Errorf("grants %+v", grants)
	}
	// The relay is the runner's own binary.
	tr.fd.mu.Lock()
	db, relay := tr.fd.specs[0], tr.fd.specs[1]
	tr.fd.mu.Unlock()
	// The database's writable layer has limits.rootfsBytes.
	if db.StorageOpt["size"] != "2147483648" {
		t.Errorf("database storage opt %v", db.StorageOpt)
	}
	if relay.Mounts[0].Source != "/usr/bin/olympos-runner" || relay.NetworkMode != "container:id-olympos-db-"+id {
		t.Errorf("relay spec %+v", relay)
	}
	// The volume carries the run's labels: a sweep finds it without its
	// container or its dir.
	tr.fd.mu.Lock()
	vl := tr.fd.volLabels[tr.vol(id)]
	tr.fd.mu.Unlock()
	if len(vl) != 2 || vl["olympos.run"] != id || vl["olympos.runner"] != tr.runnerID {
		t.Errorf("volume labels %v", vl)
	}
	if !slices.Contains(tr.hello(t).RunIds, id) {
		t.Error("the hello does not report the run")
	}
}

func TestStartServerPullFails(t *testing.T) {
	fd := newFakeDocker()
	fd.pull = func(ctx context.Context, _ string) error {
		<-ctx.Done() // an air-gapped VM: the pull hangs
		return ctx.Err()
	}
	tr := newTestRuns(t, fd, nil)
	tr.pullTimeout = 100 * time.Millisecond
	tr.hello(t)
	id := uuid.NewString()
	begin := time.Now()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "image_pull")
	if d := time.Since(begin); d > 3*time.Second {
		t.Errorf("failed after %v", d)
	}
	ops := tr.fd.opsSnapshot()
	if countPrefix(ops, "create ") != 0 || countPrefix(ops, "start ") != 0 {
		t.Errorf("a container was created: %q", ops)
	}
	fd.mu.Lock()
	vols := len(fd.volumes)
	fd.mu.Unlock()
	if vols != 0 {
		t.Errorf("volumes left: %d", vols)
	}
	if exists(filepath.Join(tr.cfg.DataDir, id)) {
		t.Error("run dir left")
	}
}

func TestStartServerNoSpace(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	other := uuid.NewString()
	tr.handle(tr.start(t, other, 1, "postgresql", "pw"))
	wantReady(t, tr.next(t), other)
	before := tr.fd.opsSnapshot()

	tr.freeDisk = func(string) (int64, error) { return 5<<30 + 512<<20, nil } // below 5 GiB + 1 GiB
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 2, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "no_space")
	if got := tr.fd.opsSnapshot(); !slices.Equal(got, before) {
		t.Errorf("docker calls after no_space: %q", got[len(before):])
	}
	if exists(filepath.Join(tr.cfg.DataDir, id)) {
		t.Error("run dir made")
	}
	// The other run is untouched.
	if tr.state(other) != stateReady || !exists(filepath.Join(tr.cfg.DataDir, other)) {
		t.Error("the other run was touched")
	}
}

func TestStartServerRefusesWithoutUserns(t *testing.T) {
	fd := newFakeDocker()
	fd.info.UsernsRemap = false
	tr := newTestRuns(t, fd, nil)
	if tr.hello(t).DockerUserns {
		t.Error("hello says userns")
	}
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "docker_not_isolated")
	if ops := tr.fd.opsSnapshot(); len(ops) != 0 {
		t.Errorf("docker calls: %q", ops)
	}
}

func TestStartServerNeedsQuota(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.quotaTest = func(context.Context) (bool, error) { return false, nil }
	if tr.hello(t).QuotaOk {
		t.Error("hello says quota_ok")
	}
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "docker_no_quota")
	if ops := tr.fd.opsSnapshot(); len(ops) != 0 {
		t.Errorf("docker calls: %q", ops)
	}
}

// A self-test that could not finish is tried again at most once per
// quotaRetryEvery: not at the next hello, capacity report or start.
func TestQuotaTestRetryBackoff(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	var mu sync.Mutex
	tries := 0
	tr.quotaTest = func(context.Context) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if tries++; tries == 1 {
			return false, errors.New("pull failed")
		}
		return true, nil
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return tries
	}
	if tr.quotaRetry != 15*time.Minute {
		t.Fatalf("retry every %v", tr.quotaRetry)
	}
	tr.hello(t)
	tr.waitQuota(t)
	if c, err := tr.Capacity(context.Background()); err != nil || c.QuotaOk {
		t.Fatalf("capacity after a failed self-test: %v %v", c, err)
	}
	if tr.hello(t).QuotaOk {
		t.Fatal("quota_ok after a failed self-test")
	}
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "docker_no_quota")
	if n := count(); n != 1 {
		t.Fatalf("self-test ran %d times before the backoff", n)
	}
	// Once the backoff has passed, the next hello tries again.
	tr.quotaMu.Lock()
	tr.quotaFailedAt = time.Now().Add(-16 * time.Minute)
	tr.quotaMu.Unlock()
	tr.hello(t)
	tr.waitQuota(t)
	if n := count(); n != 2 {
		t.Fatalf("self-test ran %d times after the backoff", n)
	}
	if !tr.hello(t).QuotaOk {
		t.Fatal("quota_ok false after the self-test passed")
	}
}

// The hello does not wait for the self-test: it reports quota_ok false
// while the test runs. Once it passes, a capacity report is due at once
// and carries quota_ok.
func TestHelloDoesNotWaitForQuotaTest(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	release := make(chan struct{})
	tr.quotaTest = func(ctx context.Context) (bool, error) {
		select {
		case <-release:
			return true, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	start := time.Now()
	h := tr.hello(t)
	if time.Since(start) > time.Second || h.QuotaOk || !h.DockerUserns {
		t.Fatalf("hello took %v: %v", time.Since(start), h)
	}
	if c, _ := tr.Capacity(context.Background()); c.QuotaOk {
		t.Fatal("capacity says quota_ok while the test runs")
	}
	select {
	case <-tr.CapacityChanged():
		t.Fatal("a capacity report is due before the test ended")
	default:
	}
	close(release)
	select {
	case <-tr.CapacityChanged():
	case <-time.After(5 * time.Second):
		t.Fatal("no capacity report due after the test")
	}
	if c, err := tr.Capacity(context.Background()); err != nil || !c.QuotaOk {
		t.Fatalf("capacity after the test: %v %v", c, err)
	}
	if !tr.hello(t).QuotaOk {
		t.Fatal("hello after the test")
	}
}

// The removal says the free disk after it: the next test may start before
// the next capacity report (found in the v0.11.1-rc.1 lab test: a second
// test got its disk from a report made while the first one's volume was
// full). XFS gives the space of a removed volume back a moment later, so
// the first reading after the removal may still be the old one.
func TestRemovedReportsTheFreeDisk(t *testing.T) {
	const full, empty = int64(20) << 30, int64(90) << 30
	for name, tc := range map[string]struct {
		inMemory bool
		removeOK bool
		want     int64
	}{
		"a run it holds":         {true, true, empty},
		"a run it does not hold": {false, true, empty},
		"a failed removal":       {true, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			fd := newFakeDocker()
			tr := newTestRuns(t, fd, nil)
			tr.hello(t)
			id := uuid.NewString()
			if tc.inMemory {
				tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
				wantReady(t, tr.next(t), id)
			}
			var after atomic.Int64
			tr.freeDisk = func(string) (int64, error) {
				if tc.inMemory {
					fd.mu.Lock()
					n := len(fd.volumes)
					fd.mu.Unlock()
					if n > 0 {
						return full, nil
					}
				}
				// Removed, not given back yet; then a part, with a pause; then
				// the rest, slowly.
				switch n := after.Add(1); {
				case n <= 3:
					return full, nil
				case n <= 6:
					return (full + empty) / 2, nil
				case n <= 16:
					return empty - (17-n)*(10<<20), nil
				}
				return empty, nil
			}
			code := ""
			if !tc.removeOK {
				fd.mu.Lock()
				fd.volumeRemoveFails = 100
				fd.mu.Unlock()
				code = "remove_failed"
			}
			tr.handle(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Stop{Stop: &pb.StopServer{RunId: id}}})
			m := tr.next(t)
			wantRemoved(t, m, id, code)
			if got := m.GetRemoved().GetFreeDiskBytes(); got != tc.want {
				t.Fatalf("free disk %d, want %d", got, tc.want)
			}
		})
	}
}

// A disk that never settles (something else frees space all the time) does
// not hold the removal's report back.
func TestRemovedDoesNotWaitForever(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	tr.settleTimeout = 50 * time.Millisecond
	var n atomic.Int64
	tr.freeDisk = func(string) (int64, error) { return n.Add(1) << 30, nil }
	id := uuid.NewString()
	start := time.Now()
	tr.handle(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Stop{Stop: &pb.StopServer{RunId: id}}})
	m := tr.next(t)
	wantRemoved(t, m, id, "")
	if m.GetRemoved().GetFreeDiskBytes() == 0 || time.Since(start) > 3*time.Second {
		t.Fatalf("%v after %v", m, time.Since(start))
	}
}

// After a restart the runner adopts the listed runs before it removes the
// leftovers: their tunnels wait for it, and each removal takes a while.
func TestSweepAdoptsBeforeItRemoves(t *testing.T) {
	fd := newFakeDocker()
	tr := newTestRuns(t, fd, nil)
	tr.hello(t)
	leftover, keep := "00000000-0000-4000-8000-000000000000", "ffffffff-0000-4000-8000-000000000000"
	if err := os.MkdirAll(filepath.Join(tr.cfg.DataDir, leftover), 0o700); err != nil {
		t.Fatal(err)
	}
	fd.mu.Lock()
	for _, name := range []string{dbName(keep), relayName(keep)} {
		fd.containers[name] = docker.Listed{Name: name, Labels: map[string]string{labelRun: keep}}
		fd.state[name] = docker.State{Running: true}
	}
	fd.mu.Unlock()
	var first atomic.Value
	tr.freeDisk = func(string) (int64, error) { // read after the leftover's removal
		first.CompareAndSwap(nil, tr.state(keep) != "")
		return 1 << 40, nil
	}
	tr.handle(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Reconcile{Reconcile: &pb.ReconcileList{Seq: 1, RunIds: []string{keep}}}})
	for range 2 {
		if m := tr.next(t); m.GetRemoved() != nil {
			wantRemoved(t, m, leftover, "")
			break
		}
	}
	if first.Load() != true {
		t.Fatal("the leftover was removed before the listed run was adopted")
	}
}

func TestStartServerInvalid(t *testing.T) {
	ca := caPEM(pki.NewForTest())
	for name, tc := range map[string]struct {
		runID  string
		engine string
		opt    startOpt
		ingest bool
	}{
		"run id not a uuid": {runID: "../../etc", engine: "postgresql"},
		"unknown engine":    {engine: "mysql"},
		"image by tag":      {engine: "postgresql", opt: func(s *pb.StartServer) { s.Image = "postgres:16" }},
		"memory above share": {engine: "postgresql", opt: func(s *pb.StartServer) {
			s.Limits.MemoryBytes = 13 << 30 // 75% of 16 GiB is 12 GiB
		}},
		"cpus above share": {engine: "postgresql", opt: func(s *pb.StartServer) { s.Limits.NanoCpus = 7e9 }},
		"no disk":          {engine: "postgresql", opt: func(s *pb.StartServer) { s.Limits.DiskBytes = 0 }},
		"no limits":        {engine: "postgresql", opt: func(s *pb.StartServer) { s.Limits = nil }},
		"native without ingest": {engine: "clickhouse", opt: func(s *pb.StartServer) {
			s.IngestCaPem = ca
		}},
		"native postgresql": {engine: "postgresql", ingest: true, opt: func(s *pb.StartServer) { s.IngestCaPem = ca }},
		"ingest ca not pem": {engine: "clickhouse", ingest: true, opt: func(s *pb.StartServer) {
			s.IngestCaPem = []byte("not a certificate")
		}},
		"bad credentials": {engine: "postgresql", opt: func(s *pb.StartServer) { s.Credentials.Ciphertext[0] ^= 1 }},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTestRuns(t, newFakeDocker(), nil)
			if tc.ingest {
				tr.cfg.Ingest = &IngestTarget{Host: "ingest.example.com", Port: 9444}
			}
			tr.hello(t)
			id := tc.runID
			if id == "" {
				id = uuid.NewString()
			}
			sealFor := id
			if tc.runID != "" {
				sealFor = uuid.NewString() // the seal refuses odd ids itself
			}
			m := tr.start(t, sealFor, 1, tc.engine, "pw")
			m.GetStart().RunId = id
			if tc.opt != nil {
				tc.opt(m.GetStart())
			}
			tr.handle(m)
			wantFailed(t, tr.next(t), id, "invalid_request")
			ops := tr.fd.opsSnapshot()
			if countPrefix(ops, "create ") != 0 || countPrefix(ops, "pull ") != 0 {
				t.Errorf("docker calls: %q", ops)
			}
			entries, _ := os.ReadDir(tr.cfg.DataDir)
			if len(entries) != 0 {
				t.Errorf("data dir has %d entries", len(entries))
			}
		})
	}
}

func TestStartServerContainerExits(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.pollEvery = 50 * time.Millisecond
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantReady(t, tr.next(t), id)
	tr.fd.setState("olympos-db-"+id, docker.State{Running: false, ExitCode: 1})
	begin := time.Now()
	wantFailed(t, tr.next(t), id, "container_exited")
	if d := time.Since(begin); d > time.Second {
		t.Errorf("container_exited after %v (poll is 50 ms)", d)
	}
	ops := tr.fd.opsSnapshot()
	for _, want := range []string{"remove olympos-relay-" + id, "remove olympos-db-" + id, "volume-remove " + tr.vol(id)} {
		if !slices.Contains(ops, want) {
			t.Errorf("no %q in %q", want, ops)
		}
	}
	if exists(filepath.Join(tr.cfg.DataDir, id)) {
		t.Error("run dir left")
	}
	if _, err := tr.DialRun(id); err == nil {
		t.Error("DialRun of a removed run")
	}
}

// The code of a stopped server says why, as far as the runner can see: a
// volume at its quota (checked before the volume is removed) is
// disk_full, even when the kernel also killed something for memory; then
// OOMKilled is oom_killed; else container_exited. A check that fails says
// nothing about the disk. While starting, the same.
func TestStoppedServerCode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		full     bool
		checkErr error
		oom      bool
		starting bool
		want     string
	}{
		{"disk full", true, nil, false, false, "disk_full"},
		{"disk full and oom", true, nil, true, false, "disk_full"},
		{"oom", false, nil, true, false, "oom_killed"},
		{"exited", false, nil, false, false, "container_exited"},
		{"check failed, oom", false, errors.New("no image"), true, false, "oom_killed"},
		{"check failed", false, errors.New("no image"), false, false, "container_exited"},
		{"disk full while starting", true, nil, false, true, "disk_full"},
		{"oom while starting", false, nil, true, true, "oom_killed"},
		// OOMKilled of the relay, Olympos's own process, says nothing about
		// the database's memory.
		{"the relay oom killed", false, nil, true, false, "container_exited"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newTestRuns(t, newFakeDocker(), nil)
			stopped := "olympos-db-"
			if strings.HasPrefix(tc.name, "the relay") {
				stopped = "olympos-relay-"
			}
			var checked []string
			var volumeThere bool
			tr.volumeFull = func(_ context.Context, runID, vol string) (bool, error) {
				checked = append(checked, runID+" "+vol)
				volumeThere = tr.fd.hasVolume(vol)
				return tc.full, tc.checkErr
			}
			id := uuid.NewString()
			if tc.starting {
				tr.probe = func(context.Context, string, string) error {
					tr.fd.setState("olympos-db-"+id, docker.State{ExitCode: 1, OOMKilled: tc.oom})
					return errors.New("not yet")
				}
			}
			tr.hello(t)
			tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
			if !tc.starting {
				wantReady(t, tr.next(t), id)
				tr.fd.setState(stopped+id, docker.State{ExitCode: 1, OOMKilled: tc.oom})
			}
			wantFailed(t, tr.next(t), id, tc.want)
			if len(checked) != 1 || checked[0] != id+" "+tr.vol(id) || !volumeThere {
				t.Errorf("volume checked for %v (the volume there: %v), want %s once before its removal", checked, volumeThere, id)
			}
			if tr.fd.hasVolume(tr.vol(id)) {
				t.Error("volume left")
			}
		})
	}
}

// The disk check reads the run's volume as the quota self-test reads one:
// a container of its image, without network or capabilities, that mounts
// the volume read-only and answers with its exit code; it is removed
// after. The image is never pulled for it.
func TestVolumeAtQuotaCheck(t *testing.T) {
	for _, tc := range []struct {
		exit    int
		local   bool
		full    bool
		wantErr bool
	}{{42, true, true, false}, {43, true, false, false}, {1, true, false, true}, {42, false, false, true}} {
		fd := newFakeDocker()
		fd.probeExit = tc.exit
		fd.images[pgImage] = tc.local
		tr := newTestRuns(t, fd, nil)
		id := uuid.NewString()
		full, err := tr.volumeAtQuotaCheck(context.Background(), id, "olympos-test-"+id+"-0123456789abcdef")
		if full != tc.full || (err != nil) != tc.wantErr {
			t.Errorf("exit %d, image local %v: full %v, err %v", tc.exit, tc.local, full, err)
			continue
		}
		fd.mu.Lock()
		probe, specs := slices.Clone(fd.probeOps), slices.Clone(fd.specs)
		fd.mu.Unlock()
		if slices.Contains(fd.opsSnapshot(), "pull "+pgImage) || slices.Contains(probe, "pull "+pgImage) {
			t.Errorf("the image was pulled for the disk check")
		}
		if !tc.local {
			if len(specs) != 0 {
				t.Errorf("a container without its image: %+v", specs)
			}
			continue
		}
		name := "olympos-quota-disk-" + id
		if !slices.Contains(probe, "create "+name) || !slices.Contains(probe, "remove "+name) {
			t.Errorf("probe ops %q", probe)
		}
		s := specs[len(specs)-1]
		want := []docker.Mount{{Type: "volume", Source: "olympos-test-" + id + "-0123456789abcdef", Target: "/q", ReadOnly: true}}
		if s.Image != pgImage || s.NetworkMode != "none" || !slices.Equal(s.CapDrop, []string{"ALL"}) || !slices.Equal(s.Mounts, want) ||
			s.Labels[labelProbe] == "" || !slices.Equal(s.SecurityOpt, []string{"no-new-privileges"}) || s.PidsLimit != 64 ||
			s.Memory != 64<<20 || s.User != "0:0" || !slices.Equal(s.Entrypoint, []string{"/bin/sh", "-c", volumeScript}) {
			t.Errorf("spec %+v", s)
		}
	}
}

// The disk check's script calls a volume full when what is left of its
// quota is under 1 % of it or 64 MiB, whichever is more: PostgreSQL
// panics when it cannot write a 16 MiB WAL segment and removes the part it
// wrote, so a 1 GiB volume it filled is left about 98 % used. It counts in
// bytes, whatever the block size. Run with a stat that answers for /q.
func TestVolumeScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	const mib, gib = 1 << 20, 1 << 30
	for _, tc := range []struct {
		name               string
		quota, free, block int64
		want               int
	}{
		{"1 GiB, full", gib, 0, 4096, volumeAtQuota},
		{"1 GiB, a WAL segment left after a panic", gib, 25 * mib, 4096, volumeAtQuota},
		{"1 GiB, under 64 MiB left", gib, 63 * mib, 4096, volumeAtQuota},
		{"1 GiB, 65 MiB left", gib, 65 * mib, 4096, volumeBelowQuota},
		{"1 GiB, half used", gib, gib / 2, 4096, volumeBelowQuota},
		{"1 GiB, 1 KiB blocks", gib, 30 * mib, 1024, volumeAtQuota},
		{"1 GiB, 64 KiB blocks", gib, 100 * mib, 65536, volumeBelowQuota},
		{"100 GiB, under 1 % left", 100 * gib, gib / 2, 4096, volumeAtQuota},
		{"100 GiB, 2 GiB left", 100 * gib, 2 * gib, 4096, volumeBelowQuota},
		{"no blocks", 0, 0, 4096, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stat := fmt.Sprintf("#!/bin/sh\n[ \"$1 $2 $3 $4\" = \"-f -c %%b %%f %%S /q\" ] || exit 9\necho %d %d %d\n",
				tc.quota/tc.block, tc.free/tc.block, tc.block)
			if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o755); err != nil { //nolint:gosec // a test's script
				t.Fatal(err)
			}
			cmd := exec.Command(sh, "-c", volumeScript)
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
			err := cmd.Run()
			got := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				got = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("exit %d, want %d", got, tc.want)
			}
		})
	}
}

// A disk check left behind (the runner killed during it, or its removal
// failed) mounts the run's volume, which Docker then refuses to remove.
// It carries the run's labels, so the sweep finds the run, and the run's
// removal removes it before the volume.
func TestLeftoverDiskCheckDoesNotPinTheVolume(t *testing.T) {
	leave := func(t *testing.T, tr *testRuns, id, vol string) {
		t.Helper()
		tr.fd.mu.Lock()
		tr.fd.images[pgImage] = true
		tr.fd.probeRemoveErr = errors.New("the runner was killed")
		tr.fd.mu.Unlock()
		if _, err := tr.volumeAtQuotaCheck(context.Background(), id, vol); err != nil {
			t.Error(err) // not Fatal: the run's goroutine may call it
			return
		}
		tr.fd.mu.Lock()
		l, ok := tr.fd.containers[diskCheckName(id)]
		tr.fd.probeRemoveErr = nil
		tr.fd.mu.Unlock()
		if !ok || l.Labels["olympos.run"] != id || l.Labels["olympos.runner"] != tr.runnerID {
			t.Errorf("the disk check left behind: %v %+v", ok, l)
		}
	}
	gone := func(t *testing.T, tr *testRuns, id string) {
		t.Helper()
		if v := tr.fd.runVolumes(id); len(v) != 0 {
			t.Errorf("the run's volumes are left: %v", v)
		}
		tr.fd.mu.Lock()
		_, left := tr.fd.containers[diskCheckName(id)]
		tr.fd.mu.Unlock()
		if left {
			t.Error("the disk check is left")
		}
	}
	t.Run("swept after a restart", func(t *testing.T) {
		tr := newTestRuns(t, newFakeDocker(), nil)
		id := uuid.NewString()
		tr.fd.addLeftover(t, tr.Runs, id)
		leave(t, tr, id, leftoverVolume(id))
		if h := tr.hello(t); !slices.Contains(h.RunIds, id) {
			t.Fatalf("run_ids %v", h.RunIds)
		}
		tr.handle(listMsg(1))
		wantRemoved(t, tr.next(t), id, "")
		gone(t, tr, id)
	})
	t.Run("a run that stopped", func(t *testing.T) {
		tr := newTestRuns(t, newFakeDocker(), nil)
		id := uuid.NewString()
		tr.volumeFull = func(_ context.Context, runID, vol string) (bool, error) {
			leave(t, tr, runID, vol)
			return true, nil
		}
		tr.hello(t)
		tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
		wantReady(t, tr.next(t), id)
		tr.fd.setState("olympos-db-"+id, docker.State{ExitCode: 1})
		wantFailed(t, tr.next(t), id, "disk_full")
		gone(t, tr, id)
	})
}

func TestStopServerRemovesAll(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantReady(t, tr.next(t), id)
	n := len(tr.fd.opsSnapshot())
	tr.handle(stopMsg(id))
	wantRemoved(t, tr.next(t), id, "")
	want := []string{"remove olympos-relay-" + id, "remove olympos-db-" + id, "volume-remove " + tr.vol(id)}
	if got := tr.fd.opsSnapshot()[n:]; !slices.Equal(got, want) {
		t.Fatalf("calls\n got %q\nwant %q", got, want)
	}
	if exists(filepath.Join(tr.cfg.DataDir, id)) {
		t.Error("run dir left")
	}
	// Stopping again is not an error.
	tr.handle(stopMsg(id))
	wantRemoved(t, tr.next(t), id, "")
}

func TestStopServerRemoveFails(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantReady(t, tr.next(t), id)
	tr.fd.mu.Lock()
	tr.fd.removeErr = errors.New("daemon busy")
	tr.fd.mu.Unlock()
	tr.handle(stopMsg(id))
	wantRemoved(t, tr.next(t), id, "remove_failed")
}

// A volume that could not be removed keeps the run dir, the sweep's
// marker: the stop reports remove_failed, and the next sweep removes the
// volume and then the dir. A Stop for it does the same.
func TestVolumeRemoveFailsKeepsDir(t *testing.T) {
	for _, later := range []string{"sweep", "stop"} {
		t.Run(later, func(t *testing.T) {
			tr := newTestRuns(t, newFakeDocker(), nil)
			tr.hello(t)
			id := uuid.NewString()
			dir := filepath.Join(tr.cfg.DataDir, id)
			tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
			wantReady(t, tr.next(t), id)
			tr.fd.mu.Lock()
			tr.fd.volumeRemoveFails = 1
			tr.fd.mu.Unlock()
			tr.handle(stopMsg(id))
			wantRemoved(t, tr.next(t), id, "remove_failed")
			if !exists(dir) || !tr.fd.hasVolume(tr.vol(id)) {
				t.Fatalf("after the failed removal: dir %v, volume %v", exists(dir), tr.fd.hasVolume(tr.vol(id)))
			}
			if later == "sweep" {
				tr.handle(listMsg(2))
			} else {
				tr.handle(stopMsg(id))
			}
			wantRemoved(t, tr.next(t), id, "")
			if exists(dir) || tr.fd.hasVolume(tr.vol(id)) {
				t.Fatalf("after the %s: dir %v, volume %v", later, exists(dir), tr.fd.hasVolume(tr.vol(id)))
			}
			if ops := tr.fd.opsSnapshot(); countPrefix(ops, "volume-remove "+tr.vol(id)) != 2 {
				t.Fatalf("calls %q", ops)
			}
		})
	}
}

// A labelled volume with no container and no dir (the run's dir went, its
// volume did not) is swept after a list that does not have its run.
func TestSweepRemovesOrphanVolume(t *testing.T) {
	fd := newFakeDocker()
	tr := newTestRuns(t, fd, nil)
	id := uuid.NewString()
	vol := "olympos-test-" + id + "-0123456789abcdef"
	fd.mu.Lock()
	fd.volumes[vol] = 1 << 30
	fd.volLabels[vol] = map[string]string{"olympos.run": id, "olympos.runner": tr.runnerID}
	// A labelled volume whose name is not the run's is not ours to remove.
	fd.volumes["other"] = 1 << 30
	fd.volLabels["other"] = map[string]string{"olympos.run": uuid.NewString()}
	fd.mu.Unlock()
	tr.hello(t)
	tr.handle(listMsg(1))
	wantRemoved(t, tr.next(t), id, "")
	tr.quiet(t, 100*time.Millisecond)
	if fd.hasVolume(vol) || !fd.hasVolume("other") {
		t.Fatalf("volumes after the sweep: run's %v, other %v", fd.hasVolume(vol), fd.hasVolume("other"))
	}
}

func TestStopServerDuringStart(t *testing.T) {
	fd := newFakeDocker()
	pulling := make(chan struct{})
	fd.pull = func(ctx context.Context, _ string) error {
		close(pulling)
		<-ctx.Done()
		return ctx.Err()
	}
	tr := newTestRuns(t, fd, nil)
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	<-pulling
	tr.handle(stopMsg(id))
	wantRemoved(t, tr.next(t), id, "")
	tr.quiet(t, 100*time.Millisecond) // no ServerFailed for a stopped start
	if exists(filepath.Join(tr.cfg.DataDir, id)) {
		t.Error("run dir left")
	}
}

func TestReconcileWaitsForList(t *testing.T) {
	fd := newFakeDocker()
	tr := newTestRuns(t, fd, nil)
	a, b := uuid.NewString(), uuid.NewString()
	fd.addLeftover(t, tr.Runs, a)
	fd.addLeftover(t, tr.Runs, b)

	h := tr.hello(t)
	ids := slices.Clone(h.RunIds)
	slices.Sort(ids)
	want := []string{a, b}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Fatalf("hello run_ids %v, want %v", h.RunIds, want)
	}
	// No list: the server may be unreachable. Nothing is removed.
	tr.quiet(t, 200*time.Millisecond)
	if ops := tr.fd.opsSnapshot(); countPrefix(ops, "remove ") != 0 || countPrefix(ops, "volume-remove ") != 0 {
		t.Fatalf("removed before a list: %q", ops)
	}

	tr.handle(listMsg(3, a))
	wantRemoved(t, tr.next(t), b, "")
	ops := tr.fd.opsSnapshot()
	wantOps := []string{"remove olympos-relay-" + b, "remove olympos-db-" + b, "volume-remove " + leftoverVolume(b)}
	if !slices.Equal(ops, wantOps) {
		t.Fatalf("calls\n got %q\nwant %q", ops, wantOps)
	}
	if exists(filepath.Join(tr.cfg.DataDir, b)) || !exists(filepath.Join(tr.cfg.DataDir, a)) {
		t.Error("wrong run dir removed")
	}
	// The kept run is adopted: it is watched again. The sweep handles ids in
	// sorted order, so b's removal can be reported before a is adopted: wait.
	waitFor(t, "the kept run a to be adopted", 2*time.Second, func() bool { return tr.state(a) == stateReady })
	tr.fd.setState("olympos-db-"+a, docker.State{ExitCode: 1})
	wantFailed(t, tr.next(t), a, "container_exited")
}

func TestReconcileKeepsNewerStart(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	c := uuid.NewString()
	tr.handle(tr.start(t, c, 5, "postgresql", "pw"))
	wantReady(t, tr.next(t), c)
	tr.handle(listMsg(4))
	tr.quiet(t, 200*time.Millisecond)
	if tr.state(c) != stateReady || countPrefix(tr.fd.opsSnapshot(), "remove ") != 0 {
		t.Fatal("a run started after the list was removed")
	}
	// A list that is newer than the start and lacks the run removes it.
	tr.handle(listMsg(6))
	wantRemoved(t, tr.next(t), c, "")
}

func TestReconcileNewStreamResetsSeq(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	c := uuid.NewString()
	tr.handle(tr.start(t, c, 5, "postgresql", "pw"))
	wantReady(t, tr.next(t), c)
	// A new stream starts its seq counter again: seq 5 of the old stream
	// says nothing about list 1 of the new one.
	tr.hello(t)
	tr.handle(listMsg(1))
	wantRemoved(t, tr.next(t), c, "")
}

func TestReconcileIgnoresForeignLabels(t *testing.T) {
	fd := newFakeDocker()
	tr := newTestRuns(t, fd, nil)
	// A container whose run label is not a run id must not steer a path.
	fd.mu.Lock()
	fd.containers["evil"] = docker.Listed{ID: "id-evil", Name: "evil", Labels: map[string]string{"olympos.run": "../victim"}}
	fd.mu.Unlock()
	// DataDir/../victim, inside the test's own temp dir.
	victim := filepath.Join(filepath.Dir(tr.cfg.DataDir), "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	if h := tr.hello(t); len(h.RunIds) != 0 {
		t.Errorf("run_ids %v", h.RunIds)
	}
	tr.handle(listMsg(1))
	tr.quiet(t, 200*time.Millisecond)
	if !exists(victim) {
		t.Fatal("a path outside the data dir was removed")
	}
}

func TestPasswordNeverInSpec(t *testing.T) {
	const canary = "canary-5f1e2d-not-in-any-spec"
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fd := newFakeDocker()
	tr := newTestRuns(t, fd, log)
	tr.hello(t)
	pg, ch := uuid.NewString(), uuid.NewString()
	var msgs []string
	tr.handle(tr.start(t, pg, 1, "postgresql", canary))
	m := tr.next(t)
	wantReady(t, m, pg)
	msgs = append(msgs, prototext.Format(m))
	tr.handle(tr.start(t, ch, 2, "clickhouse", canary))
	m = tr.next(t)
	wantReady(t, m, ch)
	msgs = append(msgs, prototext.Format(m))
	tr.handle(stopMsg(pg))
	m = tr.next(t)
	msgs = append(msgs, prototext.Format(m))

	fd.mu.Lock()
	specs := fmt.Sprintf("%#v", fd.specs)
	fd.mu.Unlock()
	if strings.Contains(specs, canary) {
		t.Error("the password is in a container spec")
	}
	if strings.Contains(logs.String(), canary) {
		t.Error("the password is in the log")
	}
	if strings.Contains(strings.Join(msgs, "\n"), canary) {
		t.Error("the password is in a message")
	}
	// On disk it is only in the PostgreSQL password file (now removed with
	// its run); ClickHouse's users file holds its SHA-256 only.
	var holders []string
	_ = filepath.WalkDir(tr.cfg.DataDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(canary)) {
				holders = append(holders, p)
			}
		}
		return nil
	})
	if len(holders) != 0 {
		t.Errorf("password in %v", holders)
	}
	sum := sha256.Sum256([]byte(canary))
	users, err := os.ReadFile(filepath.Join(tr.cfg.DataDir, ch, "users.d", "olympos.xml"))
	if err != nil || !bytes.Contains(users, []byte(hex.EncodeToString(sum[:]))) {
		t.Errorf("users file %s %v", users, err)
	}
}

func TestStartServerNativeIngest(t *testing.T) {
	// The ingest endpoint the runner dials: from runner.yaml, never from
	// the server.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(io.LimitReader(c, 5))
		got <- string(b)
	}()
	port := l.Addr().(*net.TCPAddr).Port

	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.cfg.Ingest = &IngestTarget{Host: "localhost", Port: port}
	tr.hello(t)
	id := uuid.NewString()
	ca := caPEM(pki.NewForTest())
	tr.handle(tr.start(t, id, 1, "clickhouse", "pw", func(s *pb.StartServer) { s.IngestCaPem = ca }))
	wantReady(t, tr.next(t), id)

	tr.fd.mu.Lock()
	db, relay := tr.fd.specs[0], tr.fd.specs[1]
	tr.fd.mu.Unlock()
	if !slices.Equal(db.ExtraHosts, []string{"localhost:127.0.0.1"}) {
		t.Errorf("extra hosts %v", db.ExtraHosts)
	}
	if !slices.Contains(relay.Cmd, "--ingest-port") || relay.Cmd[len(relay.Cmd)-1] != fmt.Sprint(port) {
		t.Errorf("relay cmd %v", relay.Cmd)
	}
	dir := filepath.Join(tr.cfg.DataDir, id)
	if b, err := os.ReadFile(filepath.Join(dir, "secrets", "ingest-ca.pem")); err != nil || !bytes.Equal(b, ca) {
		t.Errorf("ingest ca %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "config.d", "olympos-ingest.xml")); err != nil ||
		!bytes.Contains(b, []byte("<caConfig>/run/olympos-secrets/ingest-ca.pem</caConfig>")) {
		t.Errorf("ingest config %s %v", b, err)
	}
	// What the relay hands to ingest.sock reaches the configured endpoint.
	c, err := net.Dial("unix", filepath.Join(dir, "sock", "ingest.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if s != "hello" {
			t.Errorf("ingest got %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing reached the ingest endpoint")
	}
	if fi, err := os.Stat(filepath.Join(dir, "sock", "ingest.sock")); err != nil || fi.Mode().Perm() != 0o666 {
		t.Errorf("ingest.sock %v %v", fi, err)
	}
	tr.handle(stopMsg(id))
	wantRemoved(t, tr.next(t), id, "")
}

func TestHelloAndCapacity(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.freeDisk = func(string) (int64, error) { return 7 << 30, nil }
	tr.StartQuotaTest()
	tr.waitQuota(t)
	h := tr.hello(t)
	if h.DockerVersion != "29.1.3" || h.Cpus != 8 || h.MemoryBytes != 16<<30 || !h.DockerUserns || !h.QuotaOk ||
		h.FreeDiskBytes != 7<<30 || h.Arch == "" || len(h.RunIds) != 0 {
		t.Fatalf("hello %v", h)
	}
	c, err := tr.Capacity(context.Background())
	if err != nil || c.FreeDiskBytes != 7<<30 || c.MemoryBytes != 16<<30 || !c.QuotaOk {
		t.Fatalf("capacity %v %v", c, err)
	}
}

// The free disk is that of Docker's data root, where the tests' volumes
// are. The data dir holds small files, usually on the root filesystem: its
// size is no limit of a test's disk.
func TestFreeDiskIsDockersDataRoot(t *testing.T) {
	fd := newFakeDocker()
	fd.info.RootDir = t.TempDir()
	tr := newTestRuns(t, fd, nil)
	tr.freeDisk = func(p string) (int64, error) {
		if p == fd.info.RootDir {
			return 126 << 30, nil
		}
		return 3 << 30, nil
	}
	if h := tr.hello(t); h.FreeDiskBytes != 126<<30 {
		t.Errorf("hello: %d GiB free", h.FreeDiskBytes>>30)
	}
	c, err := tr.Capacity(context.Background())
	if err != nil || c.FreeDiskBytes != 126<<30 {
		t.Fatalf("capacity: %v %v", c, err)
	}
	// Without the data root (Docker does not answer) nothing is known.
	tr.freeDisk = func(string) (int64, error) { return 0, errors.New("no such filesystem") }
	if c, err := tr.Capacity(context.Background()); err != nil || c.FreeDiskBytes != 0 {
		t.Fatalf("unreadable data root: %v %v", c, err)
	}
}

// A start needs room for the run's small files in the data dir too.
func TestStartServerNeedsRoomInTheDataDir(t *testing.T) {
	fd := newFakeDocker()
	fd.info.RootDir = t.TempDir()
	tr := newTestRuns(t, fd, nil)
	tr.freeDisk = func(p string) (int64, error) {
		if p == fd.info.RootDir {
			return 126 << 30, nil
		}
		return 1 << 20, nil
	}
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "no_space")
}

func TestQuotaSelfTest(t *testing.T) {
	for _, tc := range []struct {
		exit  int
		ok    bool
		local bool
	}{{42, true, false}, {43, false, true}} {
		fd := newFakeDocker()
		fd.probeExit = tc.exit
		fd.images[pgImage] = tc.local
		tr := newTestRuns(t, fd, nil)
		tr.quotaTest = nil // the real self-test
		tr.hello(t)
		tr.waitQuota(t)
		if got := tr.hello(t).QuotaOk; got != tc.ok {
			t.Errorf("exit %d: quota_ok %v", tc.exit, got)
		}
		// The image is pulled only when it is not on the daemon.
		if pulled := slices.Contains(fd.opsSnapshot(), "pull "+pgImage); pulled == tc.local {
			t.Errorf("image local %v: pulled %v", tc.local, pulled)
		}
		fd.mu.Lock()
		probe := slices.Clone(fd.probeOps)
		var spec docker.ContainerSpec
		for _, s := range fd.specs {
			if s.Labels["olympos.quota-probe"] != "" {
				spec = s
			}
		}
		left := len(fd.volumes) + len(fd.containers)
		fd.mu.Unlock()
		if countPrefix(probe, "volume-create olympos-quota-") != 1 || !strings.HasSuffix(probe[0], fmt.Sprint(64<<20)) ||
			countPrefix(probe, "remove ") != 1 || countPrefix(probe, "volume-remove ") != 1 {
			t.Errorf("probe calls %q", probe)
		}
		if spec.NetworkMode != "none" || spec.Image != pgImage || spec.Labels["olympos.run"] != "" {
			t.Errorf("probe spec %+v", spec)
		}
		if left != 0 {
			t.Errorf("probe left %d objects", left)
		}
		// Once per process.
		tr.hello(t)
		fd.mu.Lock()
		again := len(fd.probeOps)
		fd.mu.Unlock()
		if again != len(probe) {
			t.Error("the self-test ran twice")
		}
	}
}

func TestQuotaProbeImageIsPinned(t *testing.T) {
	b, err := os.ReadFile("../../deploy/runner-images.env")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "RUNNER_IMAGE_POSTGRESQL_16="+quotaProbeImage+"\n") {
		t.Errorf("quotaProbeImage %s is not RUNNER_IMAGE_POSTGRESQL_16 of deploy/runner-images.env", quotaProbeImage)
	}
}

// The runner's end of a tunnel has the gateway's limits.
func TestRunnerTunnelLimits(t *testing.T) {
	if runnerTunnelLimits != (tunnel.Limits{Idle: runnerwire.TunnelIdle, Lifetime: runnerwire.TunnelLifetime}) {
		t.Fatalf("limits %+v", runnerTunnelLimits)
	}
}

func TestTunnelUnknownRunRejected(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	id := uuid.NewString()
	opened := false
	ctx := withTunnelOpener(context.Background(), func(context.Context) (tunnelStream, error) {
		opened = true
		return nil, errors.New("not expected")
	})
	tr.Handle(ctx, tr.priv, &pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_OpenTunnel{OpenTunnel: &pb.RunnerOpenTunnel{TunnelId: "t1", RunId: id}}}, tr.send)
	m := tr.next(t)
	if r := m.GetTunnelRejected(); r == nil || r.TunnelId != "t1" || r.Reason != "unknown run" {
		t.Fatalf("got %v", m)
	}
	if opened {
		t.Error("a tunnel stream was opened for an unknown run")
	}
	if _, err := tr.DialRun(id); err == nil {
		t.Error("DialRun of an unknown run")
	}
}

// pipeStream is a tunnel stream in memory.
type pipeStream struct {
	in  chan *pb.TunnelFrame
	out chan *pb.TunnelFrame
}

func (p *pipeStream) Send(f *pb.TunnelFrame) error { p.out <- f; return nil }
func (p *pipeStream) Recv() (*pb.TunnelFrame, error) {
	f, ok := <-p.in
	if !ok {
		return nil, io.EOF
	}
	return f, nil
}
func (p *pipeStream) CloseSend() error { return nil }

func TestTunnelBridgesToRun(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantReady(t, tr.next(t), id)
	// The relay's db.sock, played by the test: it echoes.
	l, err := net.Listen("unix", filepath.Join(tr.cfg.DataDir, id, "sock", "db.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			_, _ = io.Copy(c, c)
			c.Close()
		}
	}()
	ps := &pipeStream{in: make(chan *pb.TunnelFrame, 8), out: make(chan *pb.TunnelFrame, 8)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = withTunnelOpener(ctx, func(context.Context) (tunnelStream, error) { return ps, nil })
	tr.Handle(ctx, tr.priv, &pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_OpenTunnel{OpenTunnel: &pb.RunnerOpenTunnel{TunnelId: "t2", RunId: id}}}, tr.send)
	first := <-ps.out
	if first.TunnelId != "t2" || len(first.Data) != 0 {
		t.Fatalf("first frame %v", first)
	}
	if m := tr.next(t); m.GetTunnelAccepted().GetTunnelId() != "t2" {
		t.Fatalf("got %v", m)
	}
	ps.in <- &pb.TunnelFrame{Data: []byte("ping")}
	select {
	case f := <-ps.out:
		if string(f.Data) != "ping" {
			t.Fatalf("echo %q", f.Data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no echo")
	}
	close(ps.in)
}

// A test that goes back to the queue after its server started (a native
// ClickHouse test whose ingest sessions were taken) starts again under the
// same run id, maybe on a new stream whose seqs started again, so with the
// same seq. Each start gets a volume of its own random name, which Docker
// gives a quota, recorded in the run dir; each removal removes it.
func TestRequeuedRunGetsANewVolume(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	id := uuid.NewString()
	var vols []string
	for stream := range 2 {
		tr.hello(t) // a new stream: its seqs start again
		tr.handle(tr.start(t, id, 1, "clickhouse", "pw"))
		wantReady(t, tr.next(t), id)
		vol := tr.vol(id)
		vols = append(vols, vol)
		tr.fd.mu.Lock()
		db := tr.fd.specs[len(tr.fd.specs)-2]
		size, labels := tr.fd.volumes[vol], tr.fd.volLabels[vol]
		tr.fd.mu.Unlock()
		if !docker.IsRunVolume(vol, id) || db.Mounts[0].Source != vol || db.Mounts[0].Target != "/var/lib/clickhouse" {
			t.Fatalf("stream %d: the database mounts %+v, want %s", stream, db.Mounts[0], vol)
		}
		if size != 5<<30 || labels["olympos.run"] != id || labels["olympos.runner"] != tr.runnerID {
			t.Fatalf("stream %d: volume %s: size %d, labels %v", stream, vol, size, labels)
		}
		if b, err := os.ReadFile(filepath.Join(tr.cfg.DataDir, id, "volume")); err != nil || string(b) != vol {
			t.Fatalf("stream %d: the run dir records %q (%v), want %s", stream, b, err, vol)
		}
		tr.handle(stopMsg(id))
		wantRemoved(t, tr.next(t), id, "")
		if tr.fd.hasVolume(vol) {
			t.Fatalf("stream %d: volume %s left", stream, vol)
		}
	}
	if vols[0] == vols[1] {
		t.Fatalf("both starts got %s", vols[0])
	}
	ops := tr.fd.opsSnapshot()
	for _, vol := range vols {
		if countPrefix(ops, "volume-create "+vol+" ") != 1 || countPrefix(ops, "volume-remove "+vol) != 1 {
			t.Errorf("%s: calls %q", vol, ops)
		}
	}
	if countPrefix(ops, "volume-create ") != 2 {
		t.Errorf("calls %q", ops)
	}
	// Nothing grows with the starts: no record outside the runs' dirs.
	if entries, _ := os.ReadDir(tr.cfg.DataDir); len(entries) != 0 {
		t.Errorf("data dir after the runs: %v", entries)
	}
}

// The runner never makes a volume whose name the daemon has: should the
// random name be taken, the start fails before anything is made, and the
// volume that has the name stays.
func TestRunnerRefusesAnExistingVolumeName(t *testing.T) {
	fd := newFakeDocker()
	tr := newTestRuns(t, fd, nil)
	tr.hello(t)
	id := uuid.NewString()
	taken := "olympos-test-" + id + "-00000000000000ff"
	fd.mu.Lock()
	fd.volumes[taken] = 1 << 30
	fd.mu.Unlock()
	tr.newVolume = func(string) (string, error) { return taken, nil }
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "internal")
	if ops := fd.opsSnapshot(); countPrefix(ops, "volume-create ") != 0 || countPrefix(ops, "volume-remove ") != 0 || countPrefix(ops, "create ") != 0 {
		t.Fatalf("calls after the refusal: %q", ops)
	}
	if !fd.hasVolume(taken) {
		t.Error("the volume that had the name was removed")
	}
	if exists(filepath.Join(tr.cfg.DataDir, id)) {
		t.Error("run dir left")
	}
	// A name that is free works.
	tr.newVolume = docker.NewVolumeName
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantReady(t, tr.next(t), id)
}

// A run's volumes are found by its label and its names, and by the name its
// run dir records: a volume from before volumes were named per start
// (olympos-test-<run id>), an earlier attempt's, and the current one, even
// without its label. All go with the run, by the sweep or a stop. A
// labelled volume whose name is not one of its run's is left alone.
func TestOldVolumeNameStillSwept(t *testing.T) {
	setUp := func(t *testing.T, tr *testRuns, id string) []string {
		t.Helper()
		old, earlier, cur := "olympos-test-"+id, "olympos-test-"+id+"-00112233445566ff", leftoverVolume(id)
		tr.fd.addLeftover(t, tr.Runs, id)
		tr.fd.mu.Lock()
		defer tr.fd.mu.Unlock()
		for _, v := range []string{old, earlier} {
			tr.fd.volumes[v] = 1 << 30
			tr.fd.volLabels[v] = map[string]string{"olympos.run": id, "olympos.runner": tr.runnerID}
		}
		delete(tr.fd.volLabels, cur) // only the record names it
		for _, v := range []string{"olympos-test-" + id + "-x", "olympos-test-" + id + "1", "olympos-test-" + uuid.NewString()} {
			tr.fd.volumes[v] = 1 << 30
			tr.fd.volLabels[v] = map[string]string{"olympos.run": id, "olympos.runner": tr.runnerID}
		}
		return []string{old, earlier, cur}
	}
	check := func(t *testing.T, tr *testRuns, id string, gone []string) {
		t.Helper()
		for _, v := range gone {
			if tr.fd.hasVolume(v) {
				t.Errorf("%s left", v)
			}
		}
		if left := tr.fd.runVolumes(id); len(left) != 3 {
			t.Errorf("labelled volumes that are not the run's: %v, want 3 left alone", left)
		}
		if exists(filepath.Join(tr.cfg.DataDir, id)) {
			t.Error("run dir left")
		}
	}
	t.Run("sweep", func(t *testing.T) {
		tr := newTestRuns(t, newFakeDocker(), nil)
		id := uuid.NewString()
		gone := setUp(t, tr, id)
		tr.hello(t)
		tr.handle(listMsg(1))
		wantRemoved(t, tr.next(t), id, "")
		tr.quiet(t, 100*time.Millisecond)
		check(t, tr, id, gone)
	})
	t.Run("stop", func(t *testing.T) {
		tr := newTestRuns(t, newFakeDocker(), nil)
		id := uuid.NewString()
		gone := setUp(t, tr, id)
		tr.hello(t)
		tr.handle(stopMsg(id))
		wantRemoved(t, tr.next(t), id, "")
		check(t, tr, id, gone)
	})
	t.Run("adopted, then stopped", func(t *testing.T) {
		tr := newTestRuns(t, newFakeDocker(), nil)
		id := uuid.NewString()
		gone := setUp(t, tr, id)
		tr.hello(t)
		tr.handle(listMsg(1, id))
		waitFor(t, "the run to be adopted", 2*time.Second, func() bool { return tr.state(id) == stateReady })
		tr.handle(stopMsg(id))
		wantRemoved(t, tr.next(t), id, "")
		check(t, tr, id, gone)
	})
}

// An adopted run's disk check reads the volume its run dir records.
func TestAdoptedRunChecksTheRecordedVolume(t *testing.T) {
	tr := newTestRuns(t, newFakeDocker(), nil)
	id := uuid.NewString()
	tr.fd.addLeftover(t, tr.Runs, id)
	tr.fd.mu.Lock()
	tr.fd.volumes["olympos-test-"+id] = 1 << 30
	tr.fd.volLabels["olympos-test-"+id] = map[string]string{"olympos.run": id}
	tr.fd.mu.Unlock()
	checked := make(chan string, 1)
	tr.volumeFull = func(_ context.Context, _, vol string) (bool, error) {
		checked <- vol
		return true, nil
	}
	tr.hello(t)
	tr.handle(listMsg(1, id))
	waitFor(t, "the run to be adopted", 2*time.Second, func() bool { return tr.state(id) == stateReady })
	tr.fd.setState("olympos-db-"+id, docker.State{ExitCode: 1})
	wantFailed(t, tr.next(t), id, "disk_full")
	if v := <-checked; v != leftoverVolume(id) {
		t.Errorf("checked %s, want %s", v, leftoverVolume(id))
	}
}

// An image that declares a volume other than exactly the path where the
// run's volume is mounted would put data in an anonymous volume with no
// quota: Docker skips an image's VOLUME only for a mount at that very path,
// so one under it counts too. The start is refused (image_unsupported)
// before a volume or a container is made, and the log names the path. A
// volume at exactly the mounted path is fine.
func TestImageWithForeignVolumeRefused(t *testing.T) {
	t.Run("under the mounted path", func(t *testing.T) {
		var logs bytes.Buffer
		fd := newFakeDocker()
		fd.imageVolumes = map[string][]string{pgImage: {"/var/lib/postgresql/data", "/var/lib/postgresql/data/sub"}}
		tr := newTestRuns(t, fd, slog.New(slog.NewTextHandler(&logs, nil)))
		tr.hello(t)
		id := uuid.NewString()
		tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
		wantFailed(t, tr.next(t), id, "image_unsupported")
		if ops := fd.opsSnapshot(); countPrefix(ops, "volume-create ") != 0 || countPrefix(ops, "create ") != 0 {
			t.Fatalf("made for a refused image: %q", ops)
		}
		if !strings.Contains(logs.String(), "/var/lib/postgresql/data/sub") {
			t.Errorf("the log does not name the path:\n%s", logs.String())
		}
	})
	var logs bytes.Buffer
	fd := newFakeDocker()
	fd.imageVolumes = map[string][]string{pgImage: {"/var/lib/postgresql"}, chImage: {"/var/lib/clickhouse/"}}
	tr := newTestRuns(t, fd, slog.New(slog.NewTextHandler(&logs, nil)))
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "image_unsupported")
	ops := fd.opsSnapshot()
	if countPrefix(ops, "volume-create ") != 0 || countPrefix(ops, "create ") != 0 {
		t.Fatalf("made for a refused image: %q", ops)
	}
	if exists(filepath.Join(tr.cfg.DataDir, id)) {
		t.Error("run dir left")
	}
	if !strings.Contains(logs.String(), "/var/lib/postgresql") || !strings.Contains(logs.String(), "image_unsupported") {
		t.Errorf("the log does not name the path:\n%s", logs.String())
	}
	ch := uuid.NewString()
	tr.handle(tr.start(t, ch, 2, "clickhouse", "pw"))
	wantReady(t, tr.next(t), ch)
}

// Defense in depth: whatever the image said, the database container must
// mount no volume but the run's. One Docker added anyway (an anonymous
// volume, which has no quota) fails the start with image_unsupported
// before the container starts; the container goes, and the log says what
// was found.
func TestDatabaseWithAnExtraVolumeRefused(t *testing.T) {
	var logs bytes.Buffer
	fd := newFakeDocker()
	fd.extraMounts = []docker.Mount{{Type: "volume", Source: "84e04241e18d", Target: "/var/lib/postgresql/data/sub"}}
	tr := newTestRuns(t, fd, slog.New(slog.NewTextHandler(&logs, nil)))
	tr.hello(t)
	id := uuid.NewString()
	tr.handle(tr.start(t, id, 1, "postgresql", "pw"))
	wantFailed(t, tr.next(t), id, "image_unsupported")
	ops := fd.opsSnapshot()
	if countPrefix(ops, "start ") != 0 || countPrefix(ops, "create olympos-relay-") != 0 {
		t.Fatalf("started with a foreign volume: %q", ops)
	}
	fd.mu.Lock()
	_, left := fd.containers["olympos-db-"+id]
	fd.mu.Unlock()
	if left || tr.fd.hasVolume(tr.vol(id)) || exists(filepath.Join(tr.cfg.DataDir, id)) {
		t.Errorf("left: container %v, volume %v, dir %v", left, tr.fd.hasVolume(tr.vol(id)), exists(filepath.Join(tr.cfg.DataDir, id)))
	}
	if l := logs.String(); !strings.Contains(l, "84e04241e18d") || !strings.Contains(l, "/var/lib/postgresql/data/sub") {
		t.Errorf("the log does not say what was found:\n%s", l)
	}
	// Binds (the secrets, ClickHouse's config) are the runner's own.
	fd.mu.Lock()
	fd.extraMounts = nil
	fd.mu.Unlock()
	ch := uuid.NewString()
	tr.handle(tr.start(t, ch, 2, "clickhouse", "pw"))
	wantReady(t, tr.next(t), ch)
}

// The disk check mounts only a start's volume, never the bare name of a
// run from before volumes were named per start.
func TestVolumeAtQuotaCheckRefusesABareName(t *testing.T) {
	fd := newFakeDocker()
	fd.images[pgImage] = true
	tr := newTestRuns(t, fd, nil)
	id := uuid.NewString()
	for _, v := range []string{"olympos-test-" + id, "olympos-test-" + uuid.NewString() + "-0123456789abcdef", "olympos-test-" + id + "-7"} {
		if _, err := tr.volumeAtQuotaCheck(context.Background(), id, v); err == nil {
			t.Errorf("%s checked", v)
		}
	}
	fd.mu.Lock()
	n := len(fd.specs)
	fd.mu.Unlock()
	if n != 0 {
		t.Errorf("%d containers made", n)
	}
}
