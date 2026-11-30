package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	listersv1 "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/rest"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/sensitive"
)

// Runtime detection, the collection side (docs/design/runtime-security.md ›
// The agent): the agent follows the log of every Falco pod in the runtime
// namespace, one stream per node, feeds the lines to the RuntimePipeline and
// sends the events in batches. Batches go through an outbox of their own
// (8 MiB), kept while disconnected and re-sent after the reconnect; the
// server ingests them idempotently by event_id. The sensor of each node is
// reported every minute and on a change.

const (
	// DefaultRuntimeBufferBytes bounds the batches kept while disconnected.
	DefaultRuntimeBufferBytes = 8 << 20
	runtimeFlushEvery         = 2 * time.Second
	// A batch with counters and no events goes at most this often.
	runtimeCountersEvery  = 30 * time.Second
	runtimeBatchMax       = 500
	runtimeReconcileEvery = 5 * time.Second
	runtimeSensorEvery    = time.Minute
	runtimeSensorCheck    = 15 * time.Second
	runtimeBaselineEvery  = time.Minute
	// Pairs per BaselineDelta.
	runtimeBaselineBatchMax = 2000
	// The startup log is read from the container's start, at most this much.
	runtimeHeadBytes = 64 << 10
	// After an agent restart, events this old are read again: the server
	// drops the ones it has.
	runtimeCatchUp = 30 * time.Second
	// Non-JSON lines kept per container for the sensor state.
	runtimeLogLines = 400
	runtimeLineMax  = 1 << 20
	falcoLabel      = "app.kubernetes.io/name=olympos-falco"
)

// controlPlaneLabels mark the nodes Falco leaves out unless
// runtime.controlPlane is set (the chart's node affinity uses the same).
var controlPlaneLabels = []string{"node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master"}

func controlPlaneNode(n *corev1.Node) bool {
	for _, l := range controlPlaneLabels {
		if _, ok := n.Labels[l]; ok {
			return true
		}
	}
	return false
}

func init() {
	registerExtender(func(a *Agent, cfg Config, _ *rest.Config) {
		if !cfg.RuntimeEnabled {
			return
		}
		d, err := sensitive.NewDetector()
		if err != nil {
			a.log.Error("runtime detection disabled: secret detector", "err", err)
			return
		}
		a.runtime = newRuntimeCollector(a, cfg, &sensitive.Redactor{D: d})
	})
}

// logOpener opens a Falco container's log.
type logOpener func(ctx context.Context, pod string, o *corev1.PodLogOptions) (io.ReadCloser, error)

type runtimeCollector struct {
	log       *slog.Logger
	ns        string
	kube      kubernetes.Interface
	open      logOpener
	agent     *Agent
	out       *outbox
	sendState func(*pb.AgentMessage) error
	now       func() time.Time
	started   time.Time
	falcoPods listersv1.PodLister
	redact    *sensitive.Redactor
	// controlPlane: control-plane nodes have a sensor (runtime.controlPlane).
	controlPlane bool

	mu        sync.Mutex
	pipe      *RuntimePipeline
	index     RuntimePodIndex
	indexAt   time.Time
	gen, seq  uint64
	dropped   uint64 // batches the outbox dropped, for the next batch
	held      *pb.RuntimeCounters
	heldSince time.Time
	conts     map[string]*falcoStream
	lastState []*pb.SensorStatus
	lastSent  time.Time
}

// falcoStream is one Falco container (a container ID: a restart is a new
// one) and what the agent read from it.
type falcoStream struct {
	pod, node string
	lines     []string // non-JSON lines, the first runtimeLogLines
	log       FalcoLog
	metrics   *FalcoMetrics
	last      time.Time // timestamp of the last line read
	following bool
}

func newRuntimeCollector(a *Agent, cfg Config, r *sensitive.Redactor) *runtimeCollector {
	c := &runtimeCollector{
		log: a.log.With("component", "runtime"), ns: cfg.RuntimeNamespace, kube: a.kube, agent: a,
		out: newOutbox(DefaultRuntimeBufferBytes, a.log), sendState: a.send, now: time.Now,
		conts: map[string]*falcoStream{}, redact: r, controlPlane: cfg.RuntimeControlPlane,
	}
	c.out.onDrop = func(n int) {
		c.mu.Lock()
		c.dropped += uint64(n)
		c.mu.Unlock()
	}
	c.open = func(ctx context.Context, pod string, o *corev1.PodLogOptions) (io.ReadCloser, error) {
		return a.kube.CoreV1().Pods(c.ns).GetLogs(pod, o).Stream(ctx)
	}
	c.pipe = NewRuntimePipeline(RuntimePipelineConfig{HostEvents: cfg.RuntimeHostEvents, MaxPerMinute: cfg.RuntimeMaxPerMinute}, c.lookup, r)
	return c
}

// lookup is the pipeline's RuntimeLookup: the shared pod informer, indexed
// again at most once a second when a container is not found. Called with
// c.mu held.
func (c *runtimeCollector) lookup(node, id string) (RuntimePod, bool) {
	if p, ok := c.index.Lookup(node, id); ok {
		return p, true
	}
	if c.now().Sub(c.indexAt) < time.Second || c.agent == nil || c.agent.shared == nil {
		return RuntimePod{}, false
	}
	var pods []*corev1.Pod
	for _, o := range c.agent.shared.pods.GetStore().List() {
		if p, ok := o.(*corev1.Pod); ok {
			pods = append(pods, p)
		}
	}
	c.index, c.indexAt = BuildRuntimePodIndex(pods, c.agent.shared.rs.GetIndexer()), c.now()
	return c.index.Lookup(node, id)
}

func (c *runtimeCollector) run(ctx context.Context) {
	c.started = c.now()
	c.gen = uint64(c.started.UnixNano())
	if c.agent != nil && c.agent.shared != nil {
		if err := c.agent.shared.start(ctx); err != nil {
			c.log.Warn("pod inventory not synced: events may be unmatched", "err", err)
		}
	}
	f := informers.NewSharedInformerFactoryWithOptions(c.kube, informerResync, informers.WithNamespace(c.ns),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) { o.LabelSelector = falcoLabel }))
	inf := f.Core().V1().Pods()
	lister := inf.Lister()
	f.Start(ctx.Done())
	f.WaitForCacheSync(ctx.Done())
	c.mu.Lock()
	c.falcoPods = lister
	c.mu.Unlock()
	c.log.Info("runtime detection started", "namespace", c.ns)

	reconcile := time.NewTicker(runtimeReconcileEvery)
	flush := time.NewTicker(runtimeFlushEvery)
	sensors := time.NewTicker(runtimeSensorCheck)
	baseline := time.NewTicker(runtimeBaselineEvery)
	defer baseline.Stop()
	defer reconcile.Stop()
	defer flush.Stop()
	defer sensors.Stop()
	c.reconcile(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-reconcile.C:
			c.reconcile(ctx)
		case <-flush.C:
			c.flush()
		case <-sensors.C:
			c.sensorTick(ctx, false)
		case <-baseline.C:
			c.flushBaseline()
		}
	}
}

// reconcile follows each running Falco container that is not followed yet,
// and forgets containers whose pod is gone.
func (c *runtimeCollector) reconcile(ctx context.Context) {
	pods, err := c.pods()
	if err != nil {
		return
	}
	live := map[string]bool{}
	for _, p := range pods {
		st := falcoContainer(p)
		if st == nil {
			continue
		}
		for _, id := range []string{st.ContainerID, lastContainerID(st)} {
			if id != "" {
				live[id] = true
			}
		}
		if st.State.Running == nil || st.ContainerID == "" {
			continue
		}
		c.mu.Lock()
		fc := c.conts[st.ContainerID]
		if fc == nil {
			fc = &falcoStream{pod: p.Name, node: p.Spec.NodeName}
			c.conts[st.ContainerID] = fc
		}
		start := !fc.following
		fc.following = true
		since := fc.last
		c.mu.Unlock()
		if start {
			// A container that started before the agent: its startup
			// lines are read from the head, its events from a little
			// before the agent started.
			head := false
			if since.IsZero() {
				since = st.State.Running.StartedAt.Time
				if catch := c.started.Add(-runtimeCatchUp); since.Before(catch) {
					since, head = catch, true
				}
			}
			go c.follow(ctx, st.ContainerID, p.Name, since, head)
		}
	}
	c.mu.Lock()
	for id := range c.conts {
		if !live[id] {
			delete(c.conts, id)
		}
	}
	c.mu.Unlock()
}

// readHead reads the start of a container's log (or of the previous
// container's, after a restart) for its startup lines.
func (c *runtimeCollector) readHead(ctx context.Context, id, pod string, previous bool) {
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	limit := int64(runtimeHeadBytes)
	rc, err := c.open(rctx, pod, &corev1.PodLogOptions{Container: "falco", LimitBytes: &limit, Previous: previous})
	if err != nil {
		c.log.Debug("read Falco startup log", "pod", pod, "err", err)
		return
	}
	defer rc.Close()
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64<<10), runtimeLineMax)
	for sc.Scan() {
		c.addLine(id, pod, sc.Bytes(), false)
	}
}

// follow streams a container's log from since until the stream ends; the
// next reconcile follows it again from the last line read.
func (c *runtimeCollector) follow(ctx context.Context, id, pod string, since time.Time, head bool) {
	if head {
		c.readHead(ctx, id, pod, false)
	}
	defer func() {
		c.mu.Lock()
		if fc := c.conts[id]; fc != nil {
			fc.following = false
		}
		c.mu.Unlock()
	}()
	st := metav1.NewTime(since)
	rc, err := c.open(ctx, pod, &corev1.PodLogOptions{Container: "falco", Follow: true, Timestamps: true, SinceTime: &st})
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("follow Falco log", "pod", pod, "err", err)
		}
		return
	}
	defer rc.Close()
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64<<10), runtimeLineMax)
	for sc.Scan() {
		line := sc.Bytes()
		// "2026-11-29T17:42:33.778721000Z <line>" (Timestamps)
		ts, rest, ok := bytes.Cut(line, []byte(" "))
		if !ok {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, string(ts))
		if err != nil {
			continue
		}
		c.mu.Lock()
		if fc := c.conts[id]; fc != nil && at.After(fc.last) {
			fc.last = at
		}
		c.mu.Unlock()
		c.addLine(id, pod, rest, true)
	}
}

// addLine routes one line: JSON events to the pipeline (when events is
// true: not for the startup read), metrics snapshots to the sensor, other
// lines to the startup log.
func (c *runtimeCollector) addLine(id, pod string, line []byte, events bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fc := c.conts[id]
	if fc == nil {
		return
	}
	if len(line) > 0 && line[0] == '{' {
		if m, ok := ParseFalcoMetrics(string(line)); ok {
			fc.metrics = &m
			return
		}
		if events {
			c.pipe.Ingest(fc.node, line, c.now())
		}
		return
	}
	if len(fc.lines) < runtimeLogLines {
		fc.lines = append(fc.lines, string(line))
		fc.log = ParseFalcoLog(fc.lines)
	} else if l := ParseFalcoLog([]string{string(line)}); l.InitError != "" {
		// A late error, after the lines kept.
		fc.log.InitError = l.InitError
	}
}

// flush ticks the pipeline and hands its events to the outbox, at most
// runtimeBatchMax per batch.
func (c *runtimeCollector) flush() {
	c.mu.Lock()
	c.pipe.Tick(c.now())
	evs, counters := c.pipe.Drain()
	counters.BufferDropped, c.dropped = c.dropped, 0
	// Counters without events (host events, the other nodes' copies) wait
	// for the next batch with events, or runtimeCountersEvery.
	if c.held != nil {
		mergeCounters(counters, c.held)
		c.held = nil
	}
	if len(evs) == 0 && countersSet(counters) && c.now().Sub(c.heldSince) < runtimeCountersEvery {
		c.held = counters
		c.mu.Unlock()
		return
	}
	c.heldSince = c.now()
	var batches []*pb.RuntimeEventBatch
	for first := true; first || len(evs) > 0; first = false {
		n := min(len(evs), runtimeBatchMax)
		b := &pb.RuntimeEventBatch{Generation: c.gen, Events: evs[:n]}
		evs = evs[n:]
		if first {
			b.Counters = counters
		}
		if len(b.Events) == 0 && !countersSet(b.Counters) {
			continue
		}
		c.seq++
		b.Seq = c.seq
		batches = append(batches, b)
	}
	c.mu.Unlock()
	for _, b := range batches {
		c.out.deliver(&pb.AgentMessage{Msg: &pb.AgentMessage_RuntimeEvents{RuntimeEvents: b}}, c.sendState)
	}
}

func mergeCounters(dst, src *pb.RuntimeCounters) {
	dst.Sent += src.Sent
	dst.Collapsed += src.Collapsed
	dst.Unmatched += src.Unmatched
	dst.Host += src.Host
	dst.Malformed += src.Malformed
	dst.BufferDropped += src.BufferDropped
	for k, v := range src.DroppedByRule {
		dst.DroppedByRule[k] += v
	}
}

// flushBaseline sends the new baseline pairs, at most
// runtimeBaselineBatchMax per message, through the runtime outbox.
func (c *runtimeCollector) flushBaseline() {
	c.mu.Lock()
	pairs, dropped := c.pipe.DrainBaseline()
	c.mu.Unlock()
	for first := true; first || len(pairs) > 0; first = false {
		n := min(len(pairs), runtimeBaselineBatchMax)
		d := &pb.BaselineDelta{Pairs: pairs[:n]}
		pairs = pairs[n:]
		if first {
			d.Dropped = dropped
		}
		if len(d.Pairs) == 0 && d.Dropped == 0 {
			continue
		}
		c.out.deliver(&pb.AgentMessage{Msg: &pb.AgentMessage_BaselineDelta{BaselineDelta: d}}, c.sendState)
	}
}

func countersSet(c *pb.RuntimeCounters) bool {
	return c != nil && (c.Sent|c.Collapsed|c.Unmatched|c.Host|c.Malformed|c.BufferDropped != 0 || len(c.DroppedByRule) > 0)
}

// reportSensors sends the sensor report at the start of a session.
func (c *runtimeCollector) reportSensors(ctx context.Context) {
	c.sensorTick(ctx, true)
}

// pods lists the Falco pods; nothing before the informer synced.
func (c *runtimeCollector) pods() ([]*corev1.Pod, error) {
	c.mu.Lock()
	l := c.falcoPods
	c.mu.Unlock()
	if l == nil {
		return nil, errNotSynced
	}
	return l.List(labels.Everything())
}

var errNotSynced = errors.New("falco pods not synced yet")

// sensorTick builds the sensor report and sends it when it changed, every
// runtimeSensorEvery, or when force is set.
func (c *runtimeCollector) sensorTick(ctx context.Context, force bool) {
	pods, err := c.pods()
	if err != nil {
		return
	}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		c.log.Warn("list nodes for the sensor report", "err", err)
		return
	}
	byNode := map[string]*corev1.Pod{}
	for _, p := range pods {
		if p.Spec.NodeName != "" && (byNode[p.Spec.NodeName] == nil || p.CreationTimestamp.After(byNode[p.Spec.NodeName].CreationTimestamp.Time)) {
			byNode[p.Spec.NodeName] = p
		}
	}
	// The previous container's log of a pod that restarted.
	for _, p := range byNode {
		if st := falcoContainer(p); st != nil && st.State.Running == nil {
			if prev := lastContainerID(st); prev != "" {
				c.mu.Lock()
				_, have := c.conts[prev]
				if !have {
					c.conts[prev] = &falcoStream{pod: p.Name, node: p.Spec.NodeName}
				}
				c.mu.Unlock()
				if !have {
					c.readHead(ctx, prev, p.Name, true)
				}
			}
		}
	}
	now := c.now()
	c.mu.Lock()
	var report []*pb.SensorStatus
	for i := range nodes.Items {
		n := &nodes.Items[i]
		if !c.controlPlane && controlPlaneNode(n) {
			continue
		}
		in := SensorInput{Node: *n, Pod: byNode[n.Name], Now: now}
		s := &pb.SensorStatus{Node: n.Name, KernelVersion: n.Status.NodeInfo.KernelVersion}
		if in.Pod != nil {
			if st := falcoContainer(in.Pod); st != nil {
				if fc := c.conts[st.ContainerID]; fc != nil {
					in.Log, in.Metrics = fc.log, fc.metrics
				}
				if fc := c.conts[lastContainerID(st)]; fc != nil {
					in.PreviousLog = fc.log
				}
			}
		}
		cl := ClassifySensor(in)
		// The reason can be a raw Falco log line.
		s.State = string(cl.State)
		s.Reason, _ = c.redact.RedactCmdline(cl.Reason)
		s.FalcoVersion = firstNonEmpty(in.Log.Version, in.PreviousLog.Version)
		if in.Metrics != nil {
			s.FalcoVersion = firstNonEmpty(in.Metrics.Version, s.FalcoVersion)
			s.Engine = in.Metrics.Engine
			files := make([]string, 0, len(in.Metrics.RuleFiles))
			for f := range in.Metrics.RuleFiles {
				files = append(files, f)
			}
			sort.Strings(files)
			for _, f := range files {
				s.RuleLayers = append(s.RuleLayers, &pb.RuntimeRuleLayer{File: f, Sha256: in.Metrics.RuleFiles[f]})
			}
		}
		report = append(report, s)
	}
	sort.Slice(report, func(i, j int) bool { return report[i].Node < report[j].Node })
	changed := !sameSensors(report, c.lastState)
	due := force || changed || now.Sub(c.lastSent) >= runtimeSensorEvery
	c.mu.Unlock()
	if !due {
		return
	}
	if err := c.sendState(&pb.AgentMessage{Msg: &pb.AgentMessage_SensorStatus{SensorStatus: &pb.SensorStatusReport{Sensors: report}}}); err != nil {
		return
	}
	c.mu.Lock()
	c.lastState, c.lastSent = report, now
	c.mu.Unlock()
	if changed {
		for _, s := range report {
			if s.State != string(SensorRunning) {
				c.log.Info("runtime sensor", "node", s.Node, "state", s.State, "reason", s.Reason)
			}
		}
	}
}

func sameSensors(a, b []*pb.SensorStatus) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func lastContainerID(st *corev1.ContainerStatus) string {
	if t := st.LastTerminationState.Terminated; t != nil {
		return t.ContainerID
	}
	return ""
}
