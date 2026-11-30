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
	// DefaultRuntimeMaxPerMinute is the cap per cluster. A workload may
	// use a tenth of it (runtimeWorkloadShare); the first event of each
	// (workload, rule) in a minute goes even over the cap, up to the cap
	// again.
	DefaultRuntimeMaxPerMinute = 600
	runtimeWorkloadShare       = 10
	runtimeShortID             = 12
	// BaselineRule is the rule of the process baseline layer
	// (olympos_baseline.yaml): its events are pairs, never events.
	BaselineRule = "Olympos baseline execution"
	// maxBaselinePairs bounds the pairs the agent remembers having sent
	// (as hashes), maxPairsPerWorkload those of one workload and image, and
	// maxPendingPairs those waiting for the next BaselineDelta; past one of
	// them, new pairs are counted as dropped. A pair dropped from a full
	// queue is not remembered: it is learned the next time it runs.
	maxBaselinePairs    = 200_000
	maxPairsPerWorkload = 10_000
	maxPendingPairs     = 5_000
	// maxCollapseWindows bounds the collapse windows (an event past it is
	// not collapsed), and maxCollapseHeldBytes the duplicates they hold
	// to send when they end (past it, a window keeps the duplicate it
	// has, or counts the duplicates as dropped).
	maxCollapseWindows   = 20_000
	maxCollapseHeldBytes = 8 << 20
	// maxRuntimeRetry bounds the events waiting for a second lookup.
	maxRuntimeRetry = 2_000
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
	// The process baseline: hashes of the pairs sent (or pending), per
	// workload and image too, and the pairs to send.
	pairsSeen     map[[32]byte]struct{}
	pairsWorkload map[[32]byte]int
	pairsOut      []*pb.BaselinePair
	pairsDropped  uint64
	lookup        RuntimeLookup
	redact        *sensitive.Redactor
	retry         []pendingRuntimeEvent
	windows       map[[32]byte]*collapseWindow
	heldBytes     int // of the windows' held duplicates
	// The cap of the current minute: events in it, per workload, the
	// (workload, rule) keys seen and the events let over the cap as the
	// first of their key.
	minute     time.Time
	inCap      int
	inWorkload map[[32]byte]int
	keysSeen   map[[32]byte]struct{}
	overCap    int
	built      int // events built (redacted), for the tests
	out        []*pb.RuntimeEvent
	c          *pb.RuntimeCounters
}

type pendingRuntimeEvent struct {
	node string
	ev   falcoEvent
	at   time.Time // when to look it up again
}

// heldEvent is a mapped event that is not built (redacted) yet.
type heldEvent struct {
	node string
	ev   falcoEvent
	pod  RuntimePod
}

type collapseWindow struct {
	until time.Time
	rule  string
	last  *heldEvent // the latest duplicate, sent with the count
	size  int        // of last, in bytes
	n     uint32     // duplicates since the first
}

// NewRuntimePipeline returns a pipeline. redact must have its gitleaks
// detector set (sensitive.NewDetector).
func NewRuntimePipeline(cfg RuntimePipelineConfig, lookup RuntimeLookup, redact *sensitive.Redactor) *RuntimePipeline {
	if cfg.MaxPerMinute <= 0 {
		cfg.MaxPerMinute = DefaultRuntimeMaxPerMinute
	}
	return &RuntimePipeline{cfg: cfg, lookup: lookup, redact: redact, windows: map[[32]byte]*collapseWindow{}, c: newRuntimeCounters(),
		pairsSeen: map[[32]byte]struct{}{}, pairsWorkload: map[[32]byte]int{}}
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
			if first && now.Sub(e.Time) < runtimeRetryRecent && len(p.retry) < maxRuntimeRetry {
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
	p.collapse(&heldEvent{node: node, ev: e.trimmed(), pod: pod}, now)
}

// trimmed is the event with only the fields build reads.
func (e falcoEvent) trimmed() falcoEvent {
	f := make(map[string]any, len(builtFields))
	for _, k := range builtFields {
		if v, ok := e.Fields[k]; ok {
			f[k] = v
		}
	}
	e.Fields = f
	return e
}

// size is about how many bytes a held event takes.
func (e falcoEvent) size() int {
	n := 256 + len(e.Rule)
	for _, v := range e.Fields {
		if s, ok := v.(string); ok {
			n += len(s)
		}
	}
	return n
}

// hashKey hashes the parts of a key, separated by NUL.
func hashKey(parts ...string) [32]byte {
	return sha256.Sum256([]byte(strings.Join(parts, "\x00")))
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
	wk := hashKey(pod.Namespace, pod.WorkloadKind, pod.WorkloadName, pod.ImageDigest)
	k := hashKey(pod.Namespace, pod.WorkloadKind, pod.WorkloadName, pod.ImageDigest, exe, parent)
	if _, ok := p.pairsSeen[k]; ok {
		return
	}
	if len(p.pairsSeen) >= maxBaselinePairs || p.pairsWorkload[wk] >= maxPairsPerWorkload || len(p.pairsOut) >= maxPendingPairs {
		p.pairsDropped++
		return
	}
	p.pairsSeen[k] = struct{}{}
	p.pairsWorkload[wk]++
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

// builtFields are the fields of Falco's output that build reads.
var builtFields = append([]string{"proc.exepath", "proc.name", "proc.pid", "proc.ppid", "user.name", "user.uid", "proc.cmdline", "proc.pcmdline"},
	append(runtimeAncestors, runtimeFields...)...)

// build applies the allowlist and the redaction.
func (p *RuntimePipeline) build(h *heldEvent) *pb.RuntimeEvent {
	p.built++
	node, e, pod := h.node, h.ev, h.pod
	ev := &pb.RuntimeEvent{
		Rule: e.Rule, Priority: e.Priority, TimeUnixNano: e.Time.UnixNano(), Tags: e.Tags, Node: node,
		Namespace: pod.Namespace, WorkloadKind: pod.WorkloadKind, WorkloadName: pod.WorkloadName,
		Pod: pod.Pod, Container: pod.Container, ImageDigest: pod.ImageDigest, Count: 1,
	}
	pr := &pb.RuntimeProcess{
		ExePath: p.redactShort(e.str("proc.exepath")), Name: p.redactShort(e.str("proc.name")),
		Pid: e.num("proc.pid"), Ppid: e.num("proc.ppid"), User: e.str("user.name"), Uid: e.num("user.uid"),
	}
	pr.RedactedCmdline, pr.CmdlineTruncated = p.redact.RedactCmdline(e.str("proc.cmdline"))
	ev.Process = pr
	for i, k := range runtimeAncestors {
		name := e.str(k)
		if name == "" {
			break
		}
		a := &pb.RuntimeAncestor{Name: p.redactShort(name)}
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
// ends, the latest of them is sent with that count. The key is a hash of
// the command lines before redaction, so that a duplicate costs no
// redaction.
func (p *RuntimePipeline) collapse(h *heldEvent, now time.Time) {
	e := h.ev
	k := hashKey(h.pod.Namespace, h.pod.WorkloadKind, h.pod.WorkloadName, e.Rule, e.str("proc.cmdline"), e.str("proc.pcmdline"))
	if w := p.windows[k]; w != nil && now.Before(w.until) {
		w.n++
		if size := e.size(); p.heldBytes-w.size+size <= maxCollapseHeldBytes {
			p.heldBytes += size - w.size
			w.last, w.size = h, size
		}
		return
	}
	if w := p.windows[k]; w != nil {
		p.closeWindow(k, w, now)
	}
	if len(p.windows) < maxCollapseWindows {
		p.windows[k] = &collapseWindow{until: now.Add(runtimeCollapseWindow), rule: e.Rule}
	}
	p.send(h, 1, now)
}

// closeWindow sends a window's latest duplicate with their count.
func (p *RuntimePipeline) closeWindow(k [32]byte, w *collapseWindow, now time.Time) {
	delete(p.windows, k)
	p.heldBytes -= w.size
	if w.n == 0 {
		return
	}
	if w.last == nil {
		// Over maxCollapseHeldBytes since the window opened.
		p.c.DroppedByRule[w.rule] += uint64(w.n)
		return
	}
	p.c.Collapsed += uint64(w.n - 1)
	p.send(w.last, w.n, now)
}

// send applies the per-minute cap, then builds the event: an event over
// the cap is never redacted. A workload may send runtimeWorkloadShare-th
// of the cap; over its share or the cap, the first event of a (workload,
// rule) in the minute still goes, up to the cap again.
func (p *RuntimePipeline) send(h *heldEvent, count uint32, now time.Time) {
	if m := now.Truncate(time.Minute); !m.Equal(p.minute) {
		p.minute, p.inCap, p.overCap = m, 0, 0
		p.inWorkload, p.keysSeen = map[[32]byte]int{}, map[[32]byte]struct{}{}
	}
	wk := hashKey(h.pod.Namespace, h.pod.WorkloadKind, h.pod.WorkloadName)
	rk := hashKey(h.pod.Namespace, h.pod.WorkloadKind, h.pod.WorkloadName, h.ev.Rule)
	_, seen := p.keysSeen[rk]
	share := max(1, p.cfg.MaxPerMinute/runtimeWorkloadShare)
	switch {
	case p.inCap < p.cfg.MaxPerMinute && p.inWorkload[wk] < share:
		p.inCap++
		p.inWorkload[wk]++
	case !seen && p.overCap < p.cfg.MaxPerMinute:
		p.overCap++
	default:
		p.c.DroppedByRule[h.ev.Rule] += uint64(count)
		return
	}
	p.keysSeen[rk] = struct{}{}
	ev := p.build(h)
	ev.Count = count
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
		if !now.Before(w.until) {
			p.closeWindow(k, w, now)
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
