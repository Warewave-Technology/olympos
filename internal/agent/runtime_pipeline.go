package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/sensitive"
)

// The runtime detection pipeline (docs/design/runtime-security.md › The
// pipeline in the agent). Every step runs before anything leaves the
// cluster: parse, map to a workload, allowlist the fields, redact, collapse,
// cap. The pipeline is driven by its caller's clock (Ingest and Tick take
// now), so that its windows are testable.

const (
	runtimeCollapseWindow = 60 * time.Second
	runtimeRetryAfter     = 2 * time.Second
	// An event this recent whose container is not in the inventory yet is
	// looked up again once, after runtimeRetryAfter.
	runtimeRetryRecent = 10 * time.Second
	// DefaultRuntimeMaxPerMinute is the cap per cluster.
	DefaultRuntimeMaxPerMinute = 600
	runtimeShortID             = 12
	// BaselineRule is the rule of the process baseline layer
	// (olympos_baseline.yaml): its events are pairs, never events.
	BaselineRule = "Olympos baseline execution"
	// maxBaselinePairs bounds the pairs the agent remembers having sent;
	// past it, new pairs are counted as dropped.
	maxBaselinePairs = 200_000
)

// RuntimePod is what the inventory says about the pod of a container.
type RuntimePod struct {
	Namespace, Pod, Container, ImageDigest string
	WorkloadKind, WorkloadName             string
}

// RuntimeLookup finds the pod of a container on a node: an exact ID, or a
// 12-character prefix of one, among the pods of that node only.
type RuntimeLookup func(node, containerID string) (RuntimePod, bool)

// RuntimePodIndex maps container IDs to pods, per node.
type RuntimePodIndex map[string]map[string]RuntimePod

// BuildRuntimePodIndex indexes the containers (init and ephemeral ones too)
// of pods by node. rs resolves Deployments (ResolveOwner).
func BuildRuntimePodIndex(pods []*corev1.Pod, rs cache.Indexer) RuntimePodIndex {
	x := RuntimePodIndex{}
	for _, p := range pods {
		if p.Spec.NodeName == "" {
			continue
		}
		kind, name := ResolveOwner(p, rs)
		node := x[p.Spec.NodeName]
		if node == nil {
			node = map[string]RuntimePod{}
			x[p.Spec.NodeName] = node
		}
		for _, sts := range [][]corev1.ContainerStatus{p.Status.InitContainerStatuses, p.Status.ContainerStatuses, p.Status.EphemeralContainerStatuses} {
			for _, st := range sts {
				id := st.ContainerID
				if i := strings.Index(id, "://"); i >= 0 {
					id = id[i+3:]
				}
				if id == "" {
					continue
				}
				_, digest, _ := ParseImageID(st.ImageID)
				node[id] = RuntimePod{Namespace: p.Namespace, Pod: p.Name, Container: st.Name, ImageDigest: digest, WorkloadKind: kind, WorkloadName: name}
			}
		}
	}
	return x
}

// Lookup is a RuntimeLookup. A short ID that is the prefix of two
// containers on the node matches neither.
func (x RuntimePodIndex) Lookup(node, id string) (RuntimePod, bool) {
	pods := x[node]
	if p, ok := pods[id]; ok {
		return p, true
	}
	if len(id) != runtimeShortID {
		return RuntimePod{}, false
	}
	var found RuntimePod
	n := 0
	for full, p := range pods {
		if strings.HasPrefix(full, id) {
			found, n = p, n+1
		}
	}
	return found, n == 1
}

// falcoEvent is one parsed line of Falco's JSON output.
type falcoEvent struct {
	Rule     string         `json:"rule"`
	Priority string         `json:"priority"`
	Source   string         `json:"source"`
	Time     time.Time      `json:"time"`
	Tags     []string       `json:"tags"`
	Fields   map[string]any `json:"output_fields"`
}

var errNotEvent = errors.New("not a Falco event")

func parseFalcoEvent(line []byte) (falcoEvent, error) {
	var e falcoEvent
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&e); err != nil {
		return e, err
	}
	if e.Rule == "" || e.Time.IsZero() || e.Fields == nil {
		return e, errNotEvent
	}
	return e, nil
}

func (e falcoEvent) str(k string) string {
	switch v := e.Fields[k].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	}
	return ""
}

func (e falcoEvent) num(k string) int64 {
	n, _ := strconv.ParseInt(e.str(k), 10, 64)
	return n
}

// runtimeFields are the rule fields an event keeps besides the process
// and its ancestors. Every other field of Falco's output is dropped.
var runtimeFields = []string{"fd.name", "fd.sip", "fd.sport", "evt.type"}

// runtimeAncestors are the ancestor names Falco appends, parent first.
var runtimeAncestors = []string{"proc.pname", "proc.aname[2]", "proc.aname[3]", "proc.aname[4]"}

// RuntimePipelineConfig configures a RuntimePipeline.
type RuntimePipelineConfig struct {
	// HostEvents keeps events of processes on the node itself
	// (container.id=host), mapped to the workload Node/<name>. Off by default.
	HostEvents   bool
	MaxPerMinute int // 0: DefaultRuntimeMaxPerMinute
}

// RuntimePipeline turns Falco's output lines into redacted events. It is
// not safe for concurrent use.
type RuntimePipeline struct {
	cfg RuntimePipelineConfig
	// The process baseline: pairs sent (or pending) and those to send.
	pairsSeen    map[string]struct{}
	pairsOut     []*pb.BaselinePair
	pairsDropped uint64
	lookup       RuntimeLookup
	redact       *sensitive.Redactor
	retry        []pendingRuntimeEvent
	windows      map[string]*collapseWindow
	minute       time.Time
	inCap        int
	out          []*pb.RuntimeEvent
	c            *pb.RuntimeCounters
}

type pendingRuntimeEvent struct {
	node string
	ev   falcoEvent
	at   time.Time // when to look it up again
}

type collapseWindow struct {
	until time.Time
	last  *pb.RuntimeEvent // the latest duplicate, sent with the count
	n     uint32           // duplicates since the first
}

// NewRuntimePipeline returns a pipeline. redact must have its gitleaks
// detector set (sensitive.NewDetector).
func NewRuntimePipeline(cfg RuntimePipelineConfig, lookup RuntimeLookup, redact *sensitive.Redactor) *RuntimePipeline {
	if cfg.MaxPerMinute <= 0 {
		cfg.MaxPerMinute = DefaultRuntimeMaxPerMinute
	}
	return &RuntimePipeline{cfg: cfg, lookup: lookup, redact: redact, windows: map[string]*collapseWindow{}, c: newRuntimeCounters(), pairsSeen: map[string]struct{}{}}
}

func newRuntimeCounters() *pb.RuntimeCounters {
	return &pb.RuntimeCounters{DroppedByRule: map[string]uint64{}}
}

// Ingest takes one JSON line of the Falco pod on node. Falco's internal
// events (metrics snapshots, drop alerts) are not runtime events: the caller
// reads those for the sensor state, and Ingest ignores them.
func (p *RuntimePipeline) Ingest(node string, line []byte, now time.Time) {
	e, err := parseFalcoEvent(line)
	if err != nil {
		p.c.Malformed++
		return
	}
	if e.Source == "internal" {
		return
	}
	p.mapEvent(node, e, now, true)
}

func (p *RuntimePipeline) mapEvent(node string, e falcoEvent, now time.Time, first bool) {
	id := e.str("container.id")
	var pod RuntimePod
	switch {
	case id == "host":
		if !p.cfg.HostEvents {
			p.c.Host++
			return
		}
		pod = RuntimePod{WorkloadKind: "Node", WorkloadName: node}
	case id == "":
		p.c.Unmatched++
		return
	default:
		var ok bool
		if pod, ok = p.lookup(node, id); !ok {
			if first && now.Sub(e.Time) < runtimeRetryRecent {
				p.retry = append(p.retry, pendingRuntimeEvent{node: node, ev: e, at: now.Add(runtimeRetryAfter)})
				return
			}
			p.c.Unmatched++
			return
		}
	}
	if e.Rule == BaselineRule {
		p.baseline(node, e, pod)
		return
	}
	p.collapse(p.build(node, e, pod), now)
}

// baseline remembers a (workload, image, program, parent program) pair and
// queues it the first time. Host processes have no baseline.
func (p *RuntimePipeline) baseline(node string, e falcoEvent, pod RuntimePod) {
	if pod.Pod == "" {
		return
	}
	exe, parent := e.str("proc.exepath"), e.str("proc.pexepath")
	if exe == "" {
		return
	}
	k := strings.Join([]string{pod.Namespace, pod.WorkloadKind, pod.WorkloadName, pod.ImageDigest, exe, parent}, "\x00")
	if _, ok := p.pairsSeen[k]; ok {
		return
	}
	if len(p.pairsSeen) >= maxBaselinePairs {
		p.pairsDropped++
		return
	}
	p.pairsSeen[k] = struct{}{}
	cmd, cut := p.redact.RedactCmdline(e.str("proc.cmdline"))
	p.pairsOut = append(p.pairsOut, &pb.BaselinePair{
		Namespace: pod.Namespace, WorkloadKind: pod.WorkloadKind, WorkloadName: pod.WorkloadName, ImageDigest: pod.ImageDigest,
		ExePath: p.redactShort(exe), ParentExePath: p.redactShort(parent), RedactedCmdline: cmd, CmdlineTruncated: cut,
		FirstSeenUnixNano: e.Time.UnixNano(), Node: node, Pod: pod.Pod, Container: pod.Container,
	})
}

// DrainBaseline returns the new pairs and how many were dropped since the
// previous call.
func (p *RuntimePipeline) DrainBaseline() ([]*pb.BaselinePair, uint64) {
	out, d := p.pairsOut, p.pairsDropped
	p.pairsOut, p.pairsDropped = nil, 0
	return out, d
}

// build applies the allowlist and the redaction.
func (p *RuntimePipeline) build(node string, e falcoEvent, pod RuntimePod) *pb.RuntimeEvent {
	ev := &pb.RuntimeEvent{
		Rule: e.Rule, Priority: e.Priority, TimeUnixNano: e.Time.UnixNano(), Tags: e.Tags, Node: node,
		Namespace: pod.Namespace, WorkloadKind: pod.WorkloadKind, WorkloadName: pod.WorkloadName,
		Pod: pod.Pod, Container: pod.Container, ImageDigest: pod.ImageDigest, Count: 1,
	}
	pr := &pb.RuntimeProcess{
		ExePath: p.redactShort(e.str("proc.exepath")), Name: e.str("proc.name"),
		Pid: e.num("proc.pid"), Ppid: e.num("proc.ppid"), User: e.str("user.name"), Uid: e.num("user.uid"),
	}
	pr.RedactedCmdline, pr.CmdlineTruncated = p.redact.RedactCmdline(e.str("proc.cmdline"))
	ev.Process = pr
	for i, k := range runtimeAncestors {
		name := e.str(k)
		if name == "" {
			break
		}
		a := &pb.RuntimeAncestor{Name: name}
		if i == 0 {
			a.RedactedCmdline, a.CmdlineTruncated = p.redact.RedactCmdline(e.str("proc.pcmdline"))
		}
		ev.Ancestors = append(ev.Ancestors, a)
	}
	for _, k := range runtimeFields {
		if v := e.str(k); v != "" {
			if ev.Fields == nil {
				ev.Fields = map[string]string{}
			}
			ev.Fields[k] = p.redactShort(v)
		}
	}
	sum := sha256.Sum256([]byte(node + "\x00" + strconv.FormatInt(ev.TimeUnixNano, 10) + "\x00" + e.Rule + "\x00" + strconv.FormatInt(pr.Pid, 10)))
	ev.EventId = hex.EncodeToString(sum[:16])
	return ev
}

func (p *RuntimePipeline) redactShort(s string) string {
	out, _ := p.redact.RedactCmdline(s)
	return out
}

// collapse sends the first event of a (workload, rule, command, parent) at
// once and counts the identical ones of the next 60 s; when the window
// ends, the latest of them is sent with that count.
func (p *RuntimePipeline) collapse(ev *pb.RuntimeEvent, now time.Time) {
	parent := ""
	if len(ev.Ancestors) > 0 {
		parent = ev.Ancestors[0].RedactedCmdline
	}
	k := strings.Join([]string{ev.Namespace, ev.WorkloadKind, ev.WorkloadName, ev.Rule, ev.Process.RedactedCmdline, parent}, "\x00")
	if w := p.windows[k]; w != nil && now.Before(w.until) {
		w.n++
		w.last = ev
		return
	}
	p.windows[k] = &collapseWindow{until: now.Add(runtimeCollapseWindow)}
	p.send(ev, now)
}

// send applies the per-minute cap.
func (p *RuntimePipeline) send(ev *pb.RuntimeEvent, now time.Time) {
	if m := now.Truncate(time.Minute); !m.Equal(p.minute) {
		p.minute, p.inCap = m, 0
	}
	if p.inCap >= p.cfg.MaxPerMinute {
		p.c.DroppedByRule[ev.Rule] += uint64(ev.Count)
		return
	}
	p.inCap++
	p.c.Sent++
	p.out = append(p.out, ev)
}

// Tick retries the lookups that are due and closes the collapse windows
// that have ended.
func (p *RuntimePipeline) Tick(now time.Time) {
	keep := p.retry[:0]
	var due []pendingRuntimeEvent
	for _, r := range p.retry {
		if now.Before(r.at) {
			keep = append(keep, r)
		} else {
			due = append(due, r)
		}
	}
	p.retry = keep
	for _, r := range due {
		p.mapEvent(r.node, r.ev, now, false)
	}
	for k, w := range p.windows {
		if now.Before(w.until) {
			continue
		}
		delete(p.windows, k)
		if w.n > 0 {
			w.last.Count = w.n
			p.c.Collapsed += uint64(w.n - 1)
			p.send(w.last, now)
		}
	}
}

// Drain returns the events to send and the counters since the previous
// Drain.
func (p *RuntimePipeline) Drain() ([]*pb.RuntimeEvent, *pb.RuntimeCounters) {
	out, c := p.out, p.c
	p.out, p.c = nil, newRuntimeCounters()
	return out, c
}
