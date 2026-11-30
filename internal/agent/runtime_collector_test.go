package agent

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	listersv1 "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
)

type fakeLogs struct {
	mu    sync.Mutex
	calls []corev1.PodLogOptions
	// Per pod: the head (not followed) and the followed stream.
	head, stream map[string]string
	prev         map[string]string
}

func (f *fakeLogs) open(_ context.Context, pod string, o *corev1.PodLogOptions) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, *o)
	switch {
	case o.Previous:
		return io.NopCloser(strings.NewReader(f.prev[pod])), nil
	case o.Follow:
		s := f.stream[pod]
		f.stream[pod] = "" // a second follow reads nothing new
		return io.NopCloser(strings.NewReader(s)), nil
	}
	return io.NopCloser(strings.NewReader(f.head[pod])), nil
}

func (f *fakeLogs) follows() []corev1.PodLogOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []corev1.PodLogOptions
	for _, o := range f.calls {
		if o.Follow {
			out = append(out, o)
		}
	}
	return out
}

func falcoPod(name, node string, st corev1.ContainerStatus, created time.Time) *corev1.Pod {
	st.Name = "falco"
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "olympos-runtime", Name: name, CreationTimestamp: metav1.NewTime(created),
			Labels: map[string]string{"app.kubernetes.io/name": "olympos-falco"}},
		Spec:   corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{st}},
	}
}

func testNode(name, kernel string) *corev1.Node {
	n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
	n.Status.NodeInfo.KernelVersion = kernel
	return n
}

type sentMessages struct {
	mu   sync.Mutex
	msgs []*pb.AgentMessage
}

func (s *sentMessages) send(m *pb.AgentMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, m)
	return nil
}

func (s *sentMessages) all() []*pb.AgentMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pb.AgentMessage(nil), s.msgs...)
}

func newTestCollector(t *testing.T, now time.Time, logs *fakeLogs, sent *sentMessages, nodes []*corev1.Node, pods ...*corev1.Pod) *runtimeCollector {
	t.Helper()
	kube := fake.NewClientset()
	for _, n := range nodes {
		if _, err := kube.CoreV1().Nodes().Create(context.Background(), n, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	idx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, p := range pods {
		_ = idx.Add(p)
	}
	c := newRuntimeCollector(&Agent{kube: kube, log: slog.New(slog.NewTextHandler(io.Discard, nil))},
		Config{RuntimeNamespace: "olympos-runtime"}, runtimeTestRedactor(t))
	c.open, c.sendState = logs.open, sent.send
	c.now = func() time.Time { return now }
	c.started = now
	c.gen = 7
	c.falcoPods = listersv1.NewPodLister(idx)
	c.index, c.indexAt = BuildRuntimePodIndex(runtimeTestPods(), nil), now
	c.out.now = c.now
	c.out.connected(1, sent.send)
	return c
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("gave up after 5 s waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRuntimeCollectorFollowsAndSends(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	running := corev1.ContainerStatus{ContainerID: "containerd://f1", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-10 * time.Second))}}}
	ev := string(falcoLine(t, "Terminal shell in container", idA[:12], "sh -c mysql -pCANARY-col", now.Add(-time.Second), nil))
	logs := &fakeLogs{stream: map[string]string{"falco-w": strings.Join([]string{
		"2026-11-29T17:41:50.000000001Z 2026-11-29T17:41:50+0000: Falco version: 0.45.2 (aarch64)",
		"2026-11-29T17:41:50.000000002Z 2026-11-29T17:41:50+0000: Opening 'syscall' source with modern BPF probe.",
		"2026-11-29T17:41:59.000000003Z " + ev,
		"2026-11-29T17:41:59.000000004Z " + `{"output":"Falco metrics snapshot","output_fields":{"falco.version":"0.45.2","scap.engine_name":"modern_bpf","scap.n_drops":0,"scap.n_drops_prev":0,"falco.sha256_rules_file.olympos_rules_yaml":"abc"},"priority":"Informational","rule":"Falco internal: metrics snapshot","source":"internal","time":"2026-11-29T17:41:59Z"}`,
	}, "\n")}}
	sent := &sentMessages{}
	c := newTestCollector(t, now, logs, sent, []*corev1.Node{testNode("worker", "6.8.0"), testNode("control-plane", "6.8.0")},
		falcoPod("falco-w", "worker", running, now.Add(-time.Minute)))
	ctx := context.Background()
	c.reconcile(ctx)
	waitFor(t, "the follow to end", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		fc := c.conts["containerd://f1"]
		return fc != nil && !fc.following && fc.metrics != nil
	})
	// Started after the agent: followed from its start, no head read.
	f := logs.follows()
	if len(f) != 1 || !f[0].SinceTime.Time.Equal(now.Add(-10*time.Second)) || !f[0].Timestamps || f[0].Container != "falco" {
		t.Fatalf("follow options %+v", f)
	}
	c.flush()
	msgs := sent.all()
	if len(msgs) != 1 {
		t.Fatalf("%d messages", len(msgs))
	}
	b := msgs[0].GetRuntimeEvents()
	if b == nil || b.Generation != 7 || b.Seq != 1 || len(b.Events) != 1 || b.Counters.Sent != 1 {
		t.Fatalf("batch %+v", b)
	}
	if got := b.Events[0].Process.RedactedCmdline; got != "sh -c mysql -p•••" || b.Events[0].Pod != "bb" {
		t.Fatalf("event %q pod %q", got, b.Events[0].Pod)
	}
	// Nothing new: no empty batch.
	c.flush()
	if len(sent.all()) != 1 {
		t.Fatal("an empty batch was sent")
	}
	// The stream ended (a kubelet restart, say): followed again from the
	// last line read.
	c.reconcile(ctx)
	waitFor(t, "the second follow", func() bool { return len(logs.follows()) == 2 })
	if got := logs.follows()[1].SinceTime.Time; !got.Equal(time.Date(2026, 11, 29, 17, 41, 59, 4, time.UTC)) {
		t.Fatalf("second follow since %v", got)
	}

	// The sensor report: worker running with its rule layer, the control
	// plane has no Falco pod.
	c.sensorTick(ctx, true)
	var rep *pb.SensorStatusReport
	for _, m := range sent.all() {
		if r := m.GetSensorStatus(); r != nil {
			rep = r
		}
	}
	if rep == nil || len(rep.Sensors) != 2 {
		t.Fatalf("sensor report %+v", rep)
	}
	cp, w := rep.Sensors[0], rep.Sensors[1]
	if cp.Node != "control-plane" || cp.State != "not_scheduled" || w.Node != "worker" || w.State != "running" ||
		w.FalcoVersion != "0.45.2" || w.Engine != "modern_bpf" || len(w.RuleLayers) != 1 || w.RuleLayers[0].Sha256 != "abc" || w.KernelVersion != "6.8.0" {
		t.Fatalf("sensors %+v / %+v", cp, w)
	}
	// Unchanged and not due: not sent again.
	n := len(sent.all())
	c.sensorTick(ctx, false)
	if len(sent.all()) != n {
		t.Fatal("an unchanged sensor report was sent before a minute")
	}
}

// A Falco pod older than the agent: its startup lines come from the head of
// the log and its events from runtimeCatchUp before the agent started.
func TestRuntimeCollectorCatchesUpAfterAnAgentRestart(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	running := corev1.ContainerStatus{ContainerID: "containerd://f2", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-time.Hour))}}}
	logs := &fakeLogs{
		head:   map[string]string{"falco-w": strings.Join(falcoFixture(t, "running.log"), "\n")},
		stream: map[string]string{},
	}
	c := newTestCollector(t, now, logs, &sentMessages{}, nil, falcoPod("falco-w", "worker", running, now.Add(-time.Hour)))
	c.reconcile(context.Background())
	waitFor(t, "the follow", func() bool { return len(logs.follows()) == 1 })
	if got := logs.follows()[0].SinceTime.Time; !got.Equal(now.Add(-runtimeCatchUp)) {
		t.Fatalf("since %v", got)
	}
	waitFor(t, "the startup log", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		fc := c.conts["containerd://f2"]
		return fc != nil && fc.log.ProbeOpened && fc.log.Version == "0.45.2"
	})
}

// A crash-looping Falco: the previous container's log explains it.
func TestRuntimeCollectorSensorFromThePreviousLog(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	crash := corev1.ContainerStatus{
		ContainerID: "containerd://f4", RestartCount: 3,
		State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ContainerID: "containerd://f3", ExitCode: 1}},
	}
	logs := &fakeLogs{prev: map[string]string{"falco-w": strings.Join(falcoFixture(t, "driver-failed.log"), "\n")}, stream: map[string]string{}}
	sent := &sentMessages{}
	c := newTestCollector(t, now, logs, sent, []*corev1.Node{testNode("worker", "6.8.0")}, falcoPod("falco-w", "worker", crash, now.Add(-time.Minute)))
	c.reconcile(context.Background())
	if len(logs.follows()) != 0 {
		t.Fatal("a container that does not run is not followed")
	}
	c.sensorTick(context.Background(), true)
	rep := sent.all()[0].GetSensorStatus()
	if rep == nil || rep.Sensors[0].State != "driver_failed" ||
		rep.Sensors[0].Reason != "libpman: ring buffer map type is not supported (errno: 1 | message: Operation not permitted)" ||
		rep.Sensors[0].FalcoVersion != "0.45.2" {
		t.Fatalf("sensor %+v", rep)
	}
}

// Counters without events wait for a batch with events, or 30 s.
func TestRuntimeCollectorHoldsCounterOnlyBatches(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	sent := &sentMessages{}
	c := newTestCollector(t, now, &fakeLogs{stream: map[string]string{}}, sent, nil)
	c.heldSince = now
	host := falcoLine(t, "Fileless execution via memfd_create", "host", ".runc", now, nil)
	for i := range 3 {
		at := now.Add(time.Duration(i) * runtimeFlushEvery)
		c.now = func() time.Time { return at }
		c.mu.Lock()
		c.pipe.Ingest("worker", host, at)
		c.mu.Unlock()
		c.flush()
	}
	if n := len(sent.all()); n != 0 {
		t.Fatalf("%d counter-only batches sent within 30 s", n)
	}
	at := now.Add(10 * time.Second)
	c.now = func() time.Time { return at }
	c.mu.Lock()
	c.pipe.Ingest("worker", falcoLine(t, "Read sensitive file untrusted", idA[:12], "cat /etc/shadow", at, nil), at)
	c.mu.Unlock()
	c.flush()
	msgs := sent.all()
	if len(msgs) != 1 || msgs[0].GetRuntimeEvents().Counters.Host != 3 || len(msgs[0].GetRuntimeEvents().Events) != 1 {
		t.Fatalf("held counters must go with the next events: %+v", msgs)
	}
	at = now.Add(45 * time.Second)
	c.now = func() time.Time { return at }
	c.mu.Lock()
	c.pipe.Ingest("worker", host, at)
	c.mu.Unlock()
	c.flush()
	if msgs := sent.all(); len(msgs) != 2 || msgs[1].GetRuntimeEvents().Counters.Host != 1 {
		t.Fatalf("after 30 s counters go alone: %+v", msgs)
	}
}

// Batches the outbox dropped while disconnected are counted in the next
// batch.
func TestRuntimeCollectorCountsDroppedBatches(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	c := newTestCollector(t, now, &fakeLogs{stream: map[string]string{}}, &sentMessages{}, nil)
	c.out.disconnected(1)
	c.out.max = 1 // every new batch pushes the previous one out
	for i := range 3 {
		c.mu.Lock()
		c.pipe.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], "sh -c step"+string(rune('a'+i)), now, nil), now)
		c.mu.Unlock()
		c.flush()
	}
	sent := &sentMessages{}
	c.sendState = sent.send
	c.out.max = DefaultRuntimeBufferBytes
	c.out.connected(2, sent.send)
	c.mu.Lock()
	c.pipe.Ingest("worker", falcoLine(t, "Read sensitive file untrusted", idA[:12], "cat /etc/shadow", now, nil), now)
	c.mu.Unlock()
	c.flush()
	msgs := sent.all()
	last := msgs[len(msgs)-1].GetRuntimeEvents()
	// The third batch survived and is re-sent; it counts the first drop,
	// the new one the second.
	if len(msgs) != 2 || msgs[0].GetRuntimeEvents().Seq != 3 || msgs[0].GetRuntimeEvents().Counters.BufferDropped != 1 ||
		last == nil || last.Counters.BufferDropped != 1 || last.Seq != 4 {
		t.Fatalf("last batch %+v (of %d)", last, len(msgs))
	}
}

func TestRuntimeCollectorSendsBaselinePairs(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	sent := &sentMessages{}
	c := newTestCollector(t, now, &fakeLogs{stream: map[string]string{}}, sent, nil)
	c.flushBaseline()
	if len(sent.all()) != 0 {
		t.Fatal("an empty baseline delta was sent")
	}
	c.mu.Lock()
	for _, exe := range []string{"/bin/ls", "/bin/cat"} {
		c.pipe.Ingest("worker", falcoLine(t, BaselineRule, idA[:12], exe, now, map[string]any{"proc.exepath": exe, "proc.pexepath": "/bin/sh"}), now)
	}
	c.mu.Unlock()
	c.flushBaseline()
	msgs := sent.all()
	if len(msgs) != 1 || len(msgs[0].GetBaselineDelta().GetPairs()) != 2 {
		t.Fatalf("baseline delta %+v", msgs)
	}
}

// Security review v0.5, finding 23: a sensor's reason is a raw Falco log
// line; it is redacted like a command line before it is sent.
func TestRuntimeCollectorRedactsTheSensorReason(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	crash := corev1.ContainerStatus{
		ContainerID: "containerd://f4", RestartCount: 1,
		State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ContainerID: "containerd://f3", ExitCode: 1}},
	}
	logs := &fakeLogs{prev: map[string]string{"falco-w": "Falco version: 0.45.2\nError: plugin init failed: --token=CANARY-reason"}, stream: map[string]string{}}
	sent := &sentMessages{}
	c := newTestCollector(t, now, logs, sent, []*corev1.Node{testNode("worker", "6.8.0")}, falcoPod("falco-w", "worker", crash, now.Add(-time.Minute)))
	c.sensorTick(context.Background(), true)
	rep := sent.all()[0].GetSensorStatus()
	if rep == nil || rep.Sensors[0].State != "driver_failed" || strings.Contains(rep.Sensors[0].Reason, "CANARY") ||
		!strings.Contains(rep.Sensors[0].Reason, "--token=•••") {
		t.Fatalf("sensor %+v", rep)
	}
}

// Finding 4: Falco leaves control-plane nodes out by default
// (runtime.controlPlane), and the sensor report leaves them out too, so
// that they are not "not scheduled" sensors that alert. With the opt-in
// they are reported like any node.
func TestRuntimeCollectorControlPlaneNodes(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	cp := testNode("cp", "6.8.0")
	cp.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
	old := testNode("master", "6.8.0")
	old.Labels = map[string]string{"node-role.kubernetes.io/master": ""}
	nodes := []*corev1.Node{cp, old, testNode("worker", "6.8.0")}
	for _, tc := range []struct {
		controlPlane bool
		want         string
	}{{false, "worker"}, {true, "cp,master,worker"}} {
		sent := &sentMessages{}
		c := newTestCollector(t, now, &fakeLogs{stream: map[string]string{}}, sent, nodes)
		c.controlPlane = tc.controlPlane
		c.sensorTick(context.Background(), true)
		var got []string
		for _, s := range sent.all()[0].GetSensorStatus().GetSensors() {
			got = append(got, s.Node)
		}
		if strings.Join(got, ",") != tc.want {
			t.Errorf("controlPlane=%v: sensors %v, want %s", tc.controlPlane, got, tc.want)
		}
	}
}
