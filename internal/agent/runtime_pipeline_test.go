package agent

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Warewave-Technology/olympos/internal/sensitive"
)

var (
	testRedactorOnce sync.Once
	testRedactor     *sensitive.Redactor
)

func runtimeTestRedactor(t *testing.T) *sensitive.Redactor {
	t.Helper()
	testRedactorOnce.Do(func() {
		d, err := sensitive.NewDetector()
		if err != nil {
			t.Fatal(err)
		}
		testRedactor = &sensitive.Redactor{D: d}
	})
	return testRedactor
}

const (
	idA  = "745270bbc83bccfc93c6029b1310ea6cf6597e893a8270cbcd6e955f7195a343" // bb on worker
	idB  = "389395c233f5aa11c2e2a6dc0ff9e0c6f4a1e9d7b5c3a1f2e4d6c8b0a2e4f6a8" // al on worker
	idB2 = "389395c233f5bb22d3f3b7ed1aa0f1d7a5b2f0e8c6d4b2a3f5e7d9c1b3f5a7b9" // same 12-char prefix
	idC  = "f9b9f9353a6a9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d" // lis on control plane
)

func runtimeTestPods() []*corev1.Pod {
	pod := func(ns, name, node string, ids ...string) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: corev1.PodSpec{NodeName: node}}
		for i, id := range ids {
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, corev1.ContainerStatus{
				Name: fmt.Sprintf("c%d", i), ContainerID: "containerd://" + id,
				ImageID: "docker.io/library/busybox@sha256:" + strings.Repeat("ab", 32),
			})
		}
		return p
	}
	return []*corev1.Pod{
		pod("shop", "bb", "worker", idA),
		pod("shop", "al", "worker", idB, idB2),
		pod("shop", "lis", "control-plane", idC),
		pod("shop", "pending", ""),
	}
}

// falcoLine is a JSON line as Falco 0.45.2 writes it with the chart's
// config (json_include_output_property: false; append_output fields).
func falcoLine(t *testing.T, rule, cid, cmdline string, at time.Time, extra map[string]any) []byte {
	t.Helper()
	f := map[string]any{
		"container.id": cid, "evt.type": "execve", "fd.name": nil, "fd.sip": nil, "fd.sport": nil,
		"proc.aname[2]": "containerd-shim", "proc.aname[3]": nil, "proc.aname[4]": nil,
		"proc.cmdline": cmdline, "proc.exepath": "/bin/busybox", "proc.name": "sh", "proc.pid": 4242,
		"proc.pname": "sh", "proc.pcmdline": "sh -c " + cmdline, "proc.ppid": 4200,
		"user.name": "root", "user.uid": 0,
		// Not on the allowlist: never sent.
		"k8s.pod.name": nil, "container.name": nil, "evt.arg.flags": "EXE_WRITABLE", "proc.env": "PGPASSWORD=ENV-CANARY",
	}
	for k, v := range extra {
		f[k] = v
	}
	b, err := json.Marshal(map[string]any{
		"hostname": "olympos-edge-worker", "priority": "Warning", "rule": rule, "source": "syscall",
		"tags": []string{"container", "filesystem"}, "time": at.UTC().Format(time.RFC3339Nano), "output_fields": f,
		"output": "never sent: " + cmdline,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newTestPipeline(t *testing.T, cfg RuntimePipelineConfig) *RuntimePipeline {
	return NewRuntimePipeline(cfg, BuildRuntimePodIndex(runtimeTestPods(), nil).Lookup, runtimeTestRedactor(t))
}

func TestRuntimePodIndex(t *testing.T) {
	x := BuildRuntimePodIndex(runtimeTestPods(), nil)
	if p, ok := x.Lookup("worker", idA[:12]); !ok || p.Pod != "bb" || p.Container != "c0" || p.WorkloadKind != "Pod" ||
		p.ImageDigest != "sha256:"+strings.Repeat("ab", 32) {
		t.Fatalf("short ID on its node: %+v %v", p, ok)
	}
	if p, ok := x.Lookup("worker", idA); !ok || p.Pod != "bb" {
		t.Fatalf("full ID: %+v %v", p, ok)
	}
	if _, ok := x.Lookup("control-plane", idA[:12]); ok {
		t.Fatal("a container is matched on another node")
	}
	if _, ok := x.Lookup("worker", idB[:12]); ok {
		t.Fatal("an ambiguous short ID matched")
	}
	if p, ok := x.Lookup("worker", idB2); !ok || p.Container != "c1" {
		t.Fatalf("full ID with a shared prefix: %+v %v", p, ok)
	}
	if _, ok := x.Lookup("worker", idA[:8]); ok {
		t.Fatal("a prefix shorter than 12 matched")
	}
}

func TestRuntimePipelineMapsOnTheEmittingNodeOnly(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{})
	line := falcoLine(t, "Read sensitive file untrusted", idA[:12], "cat /etc/shadow", now.Add(-time.Minute), nil)
	// The shared kernel: both Falco pods report the event.
	p.Ingest("worker", line, now)
	p.Ingest("control-plane", line, now)
	p.Tick(now.Add(3 * time.Second))
	evs, c := p.Drain()
	if len(evs) != 1 || evs[0].Node != "worker" || c.Unmatched != 1 || c.Sent != 1 {
		t.Fatalf("want one event from worker, one unmatched: %d events %+v", len(evs), c)
	}
	ev := evs[0]
	if ev.Namespace != "shop" || ev.WorkloadKind != "Pod" || ev.WorkloadName != "bb" || ev.Pod != "bb" || ev.Container != "c0" ||
		ev.Rule != "Read sensitive file untrusted" || ev.Priority != "Warning" || ev.TimeUnixNano != now.Add(-time.Minute).UnixNano() ||
		ev.Count != 1 || len(ev.EventId) != 32 {
		t.Fatalf("event %+v", ev)
	}
	if ev.Process.Name != "sh" || ev.Process.Pid != 4242 || ev.Process.Ppid != 4200 || ev.Process.User != "root" ||
		ev.Process.RedactedCmdline != "cat /etc/shadow" || ev.Process.ExePath != "/bin/busybox" {
		t.Fatalf("process %+v", ev.Process)
	}
	if len(ev.Ancestors) != 2 || ev.Ancestors[0].Name != "sh" || ev.Ancestors[0].RedactedCmdline != "sh -c cat /etc/shadow" ||
		ev.Ancestors[1].Name != "containerd-shim" || ev.Ancestors[1].RedactedCmdline != "" {
		t.Fatalf("ancestors %+v", ev.Ancestors)
	}
}

// Nothing off the allowlist leaves: not Falco's output text, not
// environment fields, not unknown fields; command lines are redacted.
func TestRuntimePipelineAllowlistAndRedaction(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{})
	p.Ingest("worker", falcoLine(t, "Detect crypto miners using the Stratum protocol", idA[:12],
		"xmrig --url stratum+tcp://pool.example:3333 --pass CANARY-rt-1", now, map[string]any{
			"fd.name": "https://u:CANARY-fd@pool.example/?token=CANARY-q", "fd.sip": "203.0.113.50", "fd.sport": 3333,
		}), now)
	evs, _ := p.Drain()
	if len(evs) != 1 {
		t.Fatalf("%d events", len(evs))
	}
	b, _ := protojson.Marshal(evs[0])
	for _, leak := range []string{"CANARY", "never sent", "EXE_WRITABLE", "proc.env", "k8s.pod.name"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("event carries %q: %s", leak, b)
		}
	}
	f := evs[0].Fields
	if len(f) != 4 || f["fd.sip"] != "203.0.113.50" || f["fd.sport"] != "3333" || f["evt.type"] != "execve" ||
		f["fd.name"] != "https://u:•••@pool.example/?token=•••" {
		t.Fatalf("fields %v", f)
	}
	if evs[0].Process.RedactedCmdline != "xmrig --url stratum+tcp://pool.example:3333 --pass •••" ||
		evs[0].Ancestors[0].RedactedCmdline != "sh -c xmrig --url stratum+tcp://pool.example:3333 --pass •••" {
		t.Fatalf("redaction: %q / %q", evs[0].Process.RedactedCmdline, evs[0].Ancestors[0].RedactedCmdline)
	}
}

func TestRuntimePipelineHostEvents(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	line := falcoLine(t, "Fileless execution via memfd_create", "host", ".runc --root /var/run/docker/runtime-runc/moby", now, nil)
	p := newTestPipeline(t, RuntimePipelineConfig{})
	p.Ingest("worker", line, now)
	if evs, c := p.Drain(); len(evs) != 0 || c.Host != 1 {
		t.Fatalf("host events must be dropped and counted: %d %+v", len(evs), c)
	}
	p = newTestPipeline(t, RuntimePipelineConfig{HostEvents: true})
	p.Ingest("worker", line, now)
	if evs, _ := p.Drain(); len(evs) != 1 || evs[0].WorkloadKind != "Node" || evs[0].WorkloadName != "worker" || evs[0].Pod != "" {
		t.Fatalf("hostEvents=true: %+v", evs)
	}
}

func TestRuntimePipelineCollapse(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{})
	for i := range 4 {
		at := t0.Add(time.Duration(i) * 10 * time.Second)
		p.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], "sh", at, map[string]any{"proc.pid": 100 + i}), at)
	}
	// Another command line is another event.
	p.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], "bash", t0, nil), t0.Add(31*time.Second))
	evs, _ := p.Drain()
	if len(evs) != 2 || evs[0].Count != 1 || evs[0].Process.Pid != 100 {
		t.Fatalf("the first of each is sent at once: %+v", evs)
	}
	p.Tick(t0.Add(59 * time.Second))
	if evs, _ := p.Drain(); len(evs) != 0 {
		t.Fatalf("window still open: %+v", evs)
	}
	p.Tick(t0.Add(61 * time.Second))
	evs, c := p.Drain()
	if len(evs) != 1 || evs[0].Count != 3 || evs[0].Process.Pid != 103 || c.Collapsed != 2 {
		t.Fatalf("the three duplicates as one, the latest: %+v %+v", evs, c)
	}
	// A new window after the old one closed.
	at := t0.Add(70 * time.Second)
	p.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], "sh", at, nil), at)
	if evs, _ := p.Drain(); len(evs) != 1 || evs[0].Count != 1 {
		t.Fatalf("after the window: %+v", evs)
	}
}

func TestRuntimePipelineCap(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{MaxPerMinute: 2})
	for i := range 3 {
		p.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], fmt.Sprintf("sh -c step%d", i), t0, nil), t0)
	}
	p.Ingest("worker", falcoLine(t, "Read sensitive file untrusted", idA[:12], "cat /etc/shadow", t0, nil), t0)
	// The workload's share of a cap of 2 is one event; the first event of
	// another rule still goes.
	evs, c := p.Drain()
	if len(evs) != 2 || c.Sent != 2 || c.DroppedByRule["Terminal shell in container"] != 2 || evs[1].Rule != "Read sensitive file untrusted" {
		t.Fatalf("cap: %d events %+v", len(evs), c)
	}
	next := t0.Add(time.Minute)
	p.Ingest("worker", falcoLine(t, "Read sensitive file untrusted", idA[:12], "cat /etc/passwd", next, nil), next)
	if evs, _ := p.Drain(); len(evs) != 1 {
		t.Fatal("the cap is per minute")
	}
}

// A container that started a moment ago may not be in the inventory yet:
// one more lookup after 2 s.
func TestRuntimePipelineRetriesRecentContainers(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	const fresh = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	known := false
	lookup := func(node, id string) (RuntimePod, bool) {
		if known && node == "worker" && strings.HasPrefix(fresh, id) {
			return RuntimePod{Namespace: "shop", Pod: "new", WorkloadKind: "Pod", WorkloadName: "new"}, true
		}
		return BuildRuntimePodIndex(runtimeTestPods(), nil).Lookup(node, id)
	}
	p := NewRuntimePipeline(RuntimePipelineConfig{}, lookup, runtimeTestRedactor(t))
	p.Ingest("worker", falcoLine(t, "Terminal shell in container", fresh[:12], "sh", now.Add(-time.Second), nil), now)
	p.Tick(now.Add(time.Second))
	if evs, c := p.Drain(); len(evs) != 0 || c.Unmatched != 0 {
		t.Fatalf("before the retry: %d %+v", len(evs), c)
	}
	known = true
	p.Tick(now.Add(2 * time.Second))
	if evs, _ := p.Drain(); len(evs) != 1 || evs[0].Pod != "new" {
		t.Fatalf("after the retry: %+v", evs)
	}
	// Still unknown at the retry: unmatched. An old event is not retried.
	known = false
	p.Ingest("worker", falcoLine(t, "Terminal shell in container", fresh[:12], "sh -c a", now, nil), now)
	p.Ingest("worker", falcoLine(t, "Terminal shell in container", fresh[:12], "sh -c b", now.Add(-time.Minute), nil), now)
	if _, c := p.Drain(); c.Unmatched != 1 {
		t.Fatalf("old event: %+v", c)
	}
	p.Tick(now.Add(3 * time.Second))
	if evs, c := p.Drain(); len(evs) != 0 || c.Unmatched != 1 {
		t.Fatalf("unknown at the retry: %d %+v", len(evs), c)
	}
}

func TestRuntimePipelineSkipsWhatIsNotAnEvent(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{})
	for _, l := range []string{
		"not json", `{"rule":"x"}`, `{"rule":"x","time":"2026-11-29T17:42:33Z"}`, `[1,2]`,
	} {
		p.Ingest("worker", []byte(l), now)
	}
	p.Ingest("worker", []byte(`{"hostname":"w","output":"Falco metrics snapshot","output_fields":{"scap.n_drops":0},"priority":"Informational","rule":"Falco internal: metrics snapshot","source":"internal","time":"2026-11-29T17:42:33.778721000Z"}`), now)
	evs, c := p.Drain()
	if len(evs) != 0 || c.Malformed != 4 || c.Sent != 0 {
		t.Fatalf("%d events %+v", len(evs), c)
	}
}

func TestRuntimeEventID(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	ids := map[string]bool{}
	for _, pid := range []int{1, 1, 2} {
		p := newTestPipeline(t, RuntimePipelineConfig{})
		p.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], "sh", now, map[string]any{"proc.pid": pid}), now)
		evs, _ := p.Drain()
		ids[evs[0].EventId] = true
	}
	if len(ids) != 2 {
		t.Fatalf("the same event must get the same ID, another pid another: %v", ids)
	}
}

// The process baseline: executions of the baseline rule are pairs, sent
// once per workload, image and (program, parent); never events.
func TestRuntimePipelineBaseline(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{MaxPerMinute: 1})
	exec := func(cid, exe, parent, cmd string) []byte {
		return falcoLine(t, BaselineRule, cid, cmd, now, map[string]any{"proc.exepath": exe, "proc.pexepath": parent})
	}
	for range 3 {
		p.Ingest("worker", exec(idA[:12], "/usr/local/bin/pdftk", "/bin/sh", "pdftk report.pdf --password=CANARY-bl output out.pdf"), now)
	}
	p.Ingest("worker", exec(idA[:12], "/bin/ls", "/bin/sh", "ls /tmp"), now)
	p.Ingest("worker", exec("host", "/usr/bin/runc", "/usr/bin/containerd", "runc"), now)
	// The same program in another workload is another pair.
	p.Ingest("control-plane", exec(idC[:12], "/bin/ls", "/bin/sh", "ls"), now)
	pairs, dropped := p.DrainBaseline()
	if len(pairs) != 3 || dropped != 0 {
		t.Fatalf("pairs %+v dropped %d", pairs, dropped)
	}
	pr := pairs[0]
	if pr.WorkloadName != "bb" || pr.ExePath != "/usr/local/bin/pdftk" || pr.ParentExePath != "/bin/sh" || pr.ImageDigest != "sha256:"+strings.Repeat("ab", 32) ||
		pr.RedactedCmdline != "pdftk report.pdf --password=••• output out.pdf" || pr.Pod != "bb" || pr.Node != "worker" {
		t.Fatalf("pair %+v", pr)
	}
	// Baseline executions are never events, and the cap does not count them.
	evs, c := p.Drain()
	if len(evs) != 0 || c.Sent != 0 || len(c.DroppedByRule) != 0 {
		t.Fatalf("baseline executions became events: %d %+v", len(evs), c)
	}
	// Seen pairs are not sent again.
	p.Ingest("worker", exec(idA[:12], "/bin/ls", "/bin/sh", "ls"), now)
	if pairs, _ := p.DrainBaseline(); len(pairs) != 0 {
		t.Fatalf("a seen pair was sent again: %+v", pairs)
	}
	// Past the limit, new pairs are counted, not kept.
	for i := range maxBaselinePairs {
		p.pairsSeen[sha256.Sum256([]byte(fmt.Sprint(i)))] = struct{}{}
	}
	p.Ingest("worker", exec(idA[:12], "/bin/cat", "/bin/sh", "cat"), now)
	if pairs, dropped := p.DrainBaseline(); len(pairs) != 0 || dropped != 1 {
		t.Fatalf("over the limit: %d pairs, %d dropped", len(pairs), dropped)
	}
}

// Security review v0.5, finding 2: one workload's noise cannot use the
// whole cap. 600 events with a varying command from bb, then a reverse
// shell from al in the same minute: al's event is sent.
func TestRuntimePipelineCapPerWorkload(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{})
	for i := range DefaultRuntimeMaxPerMinute {
		p.Ingest("worker", falcoLine(t, "Read sensitive file untrusted", idA[:12], fmt.Sprintf("cat /etc/shadow %d", i), t0, nil), t0)
	}
	at := t0.Add(10 * time.Second)
	p.Ingest("worker", falcoLine(t, "Redirect STDOUT/STDIN to Network Connection in Container", idB2, "sh -i", at, nil), at)
	evs, c := p.Drain()
	if last := evs[len(evs)-1]; last.Pod != "al" {
		t.Fatalf("the reverse shell was dropped: last pod %q, %+v", last.Pod, c.DroppedByRule)
	}
	if n := len(evs) - 1; n != DefaultRuntimeMaxPerMinute/10 {
		t.Fatalf("bb sent %d events, want its share %d", n, DefaultRuntimeMaxPerMinute/10)
	}

	// Ten noisy workloads use the whole cap; the first event of another
	// (workload, rule) still goes, the second does not.
	p = newTestPipeline(t, RuntimePipelineConfig{MaxPerMinute: 10})
	pods := make([]*corev1.Pod, 0, 12)
	for w := range 12 {
		id := fmt.Sprintf("%064x", w+1)
		pods = append(pods, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: fmt.Sprintf("w%d", w)}, Spec: corev1.PodSpec{NodeName: "worker"},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "c", ContainerID: "containerd://" + id}}}})
	}
	p.lookup = BuildRuntimePodIndex(pods, nil).Lookup
	for w := range 10 {
		for i := range 3 {
			p.Ingest("worker", falcoLine(t, "Terminal shell in container", fmt.Sprintf("%064x", w+1), fmt.Sprintf("sh %d", i), t0, nil), t0)
		}
	}
	if evs, c := p.Drain(); len(evs) != 10 || c.DroppedByRule["Terminal shell in container"] != 20 {
		t.Fatalf("each workload's share: %d events, %+v", len(evs), c.DroppedByRule)
	}
	for i := range 2 {
		p.Ingest("worker", falcoLine(t, "Redirect STDOUT/STDIN to Network Connection in Container", fmt.Sprintf("%064x", 11), fmt.Sprintf("sh -i %d", i), t0, nil), t0)
	}
	if evs, c := p.Drain(); len(evs) != 1 || evs[0].Pod != "w10" || c.DroppedByRule["Redirect STDOUT/STDIN to Network Connection in Container"] != 1 {
		t.Fatalf("the first of a new (workload, rule) over the cap: %d events %+v", len(evs), c.DroppedByRule)
	}
}

// Finding 16: what a workload makes the agent hold and compute is bounded.
// Events over the cap are never built (redacted), the collapse windows and
// their held events are bounded, and baseline pairs are kept as hashes,
// bounded per workload and while they wait to be sent.
func TestRuntimePipelineBounds(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{MaxPerMinute: 10})
	long := strings.Repeat("x", 900)
	for i := range 3000 {
		p.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], fmt.Sprintf("sh %d %s", i, long), t0, nil), t0)
	}
	if p.built > 2*10 {
		t.Fatalf("%d events built (redacted) for a cap of 10", p.built)
	}
	for i := range maxCollapseWindows + 100 {
		p.Ingest("worker", falcoLine(t, "Read sensitive file untrusted", idA[:12], fmt.Sprintf("cat %d", i), t0, nil), t0)
	}
	if len(p.windows) > maxCollapseWindows {
		t.Fatalf("%d collapse windows", len(p.windows))
	}
	// Duplicates of long command lines: the held events are bounded in bytes.
	huge := strings.Repeat("y", 3500)
	p = newTestPipeline(t, RuntimePipelineConfig{})
	for i := range 3000 {
		for range 2 {
			p.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], fmt.Sprintf("sh %d %s", i, huge), t0, nil), t0)
		}
	}
	if p.heldBytes > maxCollapseHeldBytes {
		t.Fatalf("collapse windows hold %d bytes", p.heldBytes)
	}
	// Duplicates that were not held are counted under their rule.
	p.Drain()
	p.Tick(t0.Add(2 * time.Minute))
	if _, c := p.Drain(); c.DroppedByRule[""] != 0 || c.DroppedByRule["Terminal shell in container"] == 0 || p.heldBytes != 0 {
		t.Fatalf("windows closed: %+v, %d bytes held", c.DroppedByRule, p.heldBytes)
	}

	// Baseline: pairs wait in a bounded queue; the ones over it are counted
	// and learned again later, not remembered.
	p = newTestPipeline(t, RuntimePipelineConfig{})
	exec := func(exe string) []byte {
		return falcoLine(t, BaselineRule, idA[:12], "run", t0, map[string]any{"proc.exepath": exe, "proc.pexepath": "/bin/sh"})
	}
	for i := range maxPendingPairs + 10 {
		p.Ingest("worker", exec(fmt.Sprintf("/bin/%d", i)), t0)
	}
	if pairs, dropped := p.DrainBaseline(); len(pairs) != maxPendingPairs || dropped != 10 {
		t.Fatalf("pending pairs: %d sent, %d dropped", len(pairs), dropped)
	}
	p.Ingest("worker", exec(fmt.Sprintf("/bin/%d", maxPendingPairs)), t0)
	if pairs, _ := p.DrainBaseline(); len(pairs) != 1 {
		t.Fatal("a pair dropped from a full queue is never learned")
	}
	// One workload cannot fill the agent's memory of pairs.
	for i := range maxPairsPerWorkload + 10 {
		p.Ingest("worker", exec(fmt.Sprintf("/w/%d", i)), t0)
		if i%maxPendingPairs == 0 {
			p.DrainBaseline()
		}
	}
	p.DrainBaseline()
	if len(p.pairsSeen) > maxPairsPerWorkload {
		t.Fatalf("one workload holds %d pairs", len(p.pairsSeen))
	}
	p.Ingest("worker", falcoLine(t, BaselineRule, idB2, "run", t0, map[string]any{"proc.exepath": "/bin/other", "proc.pexepath": "/bin/sh"}), t0)
	if pairs, _ := p.DrainBaseline(); len(pairs) != 1 {
		t.Fatal("another workload's pairs are refused")
	}
}

// Finding 23: process and ancestor names (comm) are redacted too.
func TestRuntimePipelineRedactsNames(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 42, 0, 0, time.UTC)
	p := newTestPipeline(t, RuntimePipelineConfig{})
	p.Ingest("worker", falcoLine(t, "Terminal shell in container", idA[:12], "sh", now, map[string]any{
		"proc.name": "token=Zk9q2Lm", "proc.pname": "pass=Zk9q2Ln", "proc.aname[2]": "secret=Zk9q2Lo",
	}), now)
	evs, _ := p.Drain()
	b, _ := protojson.Marshal(evs[0])
	if strings.Contains(string(b), "Zk9q2L") {
		t.Fatalf("a name leaks: %s", b)
	}
}
