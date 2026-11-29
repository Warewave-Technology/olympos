package agent

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// Runtime detection sensors (docs/design/runtime-security.md › Sensors): one
// per node, the Falco pod of the agent chart's DaemonSet. The state comes
// from the node, the pod's status, Falco's startup log and its metrics
// snapshot. A failing probe logs the "Opening ... modern BPF probe" line too,
// so that line alone never means running.

// SensorState is a sensor's state, as the server stores it.
type SensorState string

const (
	SensorRunning      SensorState = "running"
	SensorStarting     SensorState = "starting"
	SensorDriverFailed SensorState = "driver_failed"
	SensorKernelTooOld SensorState = "kernel_too_old"
	SensorNotScheduled SensorState = "not_scheduled"
	SensorDropping     SensorState = "dropping"
)

// sensorStartGrace is how long a Falco pod may take to open its probe.
const sensorStartGrace = 5 * time.Minute

// FalcoLog is what the agent reads from a Falco container's startup log.
type FalcoLog struct {
	Version     string // "0.45.2"
	ProbeOpened bool   // "Opening 'syscall' source with modern BPF probe."
	// InitError is Falco's reason for stopping ("" while it runs): the
	// probe's own error line when it printed one.
	InitError string
	BTFError  bool
}

var (
	falcoLogTime    = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}: `)
	falcoLogVersion = regexp.MustCompile(`^Falco version: (\S+)`)
)

// ParseFalcoLog reads the non-JSON lines of a Falco container's log (the
// JSON lines are events and metrics snapshots; they are skipped).
func ParseFalcoLog(lines []string) FalcoLog {
	var l FalcoLog
	var prev string // the last line that can explain an error
	for _, raw := range lines {
		line := strings.TrimSpace(falcoLogTime.ReplaceAllString(raw, ""))
		if line == "" || strings.HasPrefix(line, "{") {
			continue
		}
		if m := falcoLogVersion.FindStringSubmatch(line); m != nil {
			l.Version = m[1]
		}
		switch {
		case strings.HasPrefix(line, "Opening 'syscall' source with modern BPF probe"):
			l.ProbeOpened = true
		case strings.HasPrefix(line, "Runtime error: "):
			l.InitError = line
		case strings.HasPrefix(line, "An error occurred in an event source"), strings.HasPrefix(line, "Error: "):
			if l.InitError == "" {
				l.InitError = line
				if prev != "" {
					l.InitError = prev
				}
			}
		}
		if strings.Contains(line, "BTF") && (strings.Contains(line, "error") || strings.Contains(line, "fail") || strings.Contains(line, "not found")) {
			l.BTFError = true
		}
		// The probe's error line, such as "libpman: ring buffer map type is
		// not supported (errno: 1 | ...)". TOCTOU tracepoint warnings are
		// printed by running probes too: they explain nothing.
		if strings.Contains(line, "errno") && !strings.Contains(line, "TOCTOU") {
			prev = line
		}
	}
	return l
}

// FalcoMetrics is the part of a "Falco metrics snapshot" the sensor report
// uses.
type FalcoMetrics struct {
	Version   string
	Engine    string            // "modern_bpf"
	RuleFiles map[string]string // file name → SHA-256
	Drops     uint64            // kernel drops since the previous snapshot
	Events    uint64
}

// ParseFalcoMetrics reads one JSON line of Falco's output. ok is false for
// any line that is not a metrics snapshot.
func ParseFalcoMetrics(line string) (m FalcoMetrics, ok bool) {
	var v struct {
		Rule   string         `json:"rule"`
		Fields map[string]any `json:"output_fields"`
	}
	if json.Unmarshal([]byte(line), &v) != nil || v.Rule != "Falco internal: metrics snapshot" {
		return m, false
	}
	str := func(k string) string { s, _ := v.Fields[k].(string); return s }
	num := func(k string) uint64 { f, _ := v.Fields[k].(float64); return uint64(f) }
	m.Version, m.Engine = str("falco.version"), str("scap.engine_name")
	if d, p := num("scap.n_drops"), num("scap.n_drops_prev"); d > p {
		m.Drops = d - p
	}
	if e, p := num("scap.n_evts"), num("scap.n_evts_prev"); e > p {
		m.Events = e - p
	}
	for k, x := range v.Fields {
		if f, found := strings.CutPrefix(k, "falco.sha256_rules_file."); found {
			if s, _ := x.(string); s != "" {
				if m.RuleFiles == nil {
					m.RuleFiles = map[string]string{}
				}
				m.RuleFiles[f] = s
			}
		}
	}
	return m, true
}

// SensorInput is what the agent knows about one node's sensor.
type SensorInput struct {
	Node corev1.Node
	// Pod is the Falco pod on the node, nil when there is none.
	Pod *corev1.Pod
	// Log is the current container's startup log, PreviousLog the last
	// terminated one's (after a restart).
	Log, PreviousLog FalcoLog
	// Metrics is the last snapshot of the current container, nil before
	// the first.
	Metrics *FalcoMetrics
	Now     time.Time
}

// Sensor is one node's sensor state and why.
type Sensor struct {
	Node   string
	State  SensorState
	Reason string // a log line or a pod reason, "" when running
}

// ClassifySensor applies the states of the design's table. The first match
// wins: not_scheduled, kernel_too_old, driver_failed, starting, dropping,
// running. kernel_too_old explains a sensor that does not run: a Falco that
// runs on an older kernel (one with backported BTF) is running.
func ClassifySensor(in SensorInput) Sensor {
	s := Sensor{Node: in.Node.Name}
	if in.Pod == nil {
		s.State = SensorNotScheduled
		return s
	}
	c := falcoContainer(in.Pod)
	running := c != nil && c.State.Running != nil
	failed := in.Log.InitError != "" || (c != nil && c.State.Terminated != nil) ||
		(c != nil && c.RestartCount > 0 && in.PreviousLog.InitError != "")
	healthy := running && in.Log.ProbeOpened && in.Log.InitError == ""

	if !healthy {
		kernel := in.Node.Status.NodeInfo.KernelVersion
		if kernelBelow(kernel, 5, 8) {
			s.State, s.Reason = SensorKernelTooOld, "kernel "+kernel
			return s
		}
		if in.Log.BTFError || in.PreviousLog.BTFError {
			s.State, s.Reason = SensorKernelTooOld, firstNonEmpty(in.Log.InitError, in.PreviousLog.InitError, "no BTF")
			return s
		}
	}
	age := in.Now.Sub(in.Pod.CreationTimestamp.Time)
	switch {
	case healthy:
	case failed:
		s.State = SensorDriverFailed
		s.Reason = firstNonEmpty(in.Log.InitError, in.PreviousLog.InitError, waitingReason(c))
		return s
	case age < sensorStartGrace:
		s.State = SensorStarting
		return s
	default:
		s.State = SensorDriverFailed
		s.Reason = firstNonEmpty(waitingReason(c), "the probe did not open within 5 min")
		return s
	}
	if in.Metrics != nil && in.Metrics.Drops > 0 {
		s.State, s.Reason = SensorDropping, strconv.FormatUint(in.Metrics.Drops, 10)+" kernel drops since the previous snapshot"
		return s
	}
	s.State = SensorRunning
	return s
}

func falcoContainer(p *corev1.Pod) *corev1.ContainerStatus {
	for i := range p.Status.ContainerStatuses {
		if p.Status.ContainerStatuses[i].Name == "falco" {
			return &p.Status.ContainerStatuses[i]
		}
	}
	return nil
}

func waitingReason(c *corev1.ContainerStatus) string {
	switch {
	case c == nil:
		return "no container status"
	case c.State.Waiting != nil:
		return c.State.Waiting.Reason
	case c.State.Terminated != nil:
		return c.State.Terminated.Reason
	}
	return ""
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// kernelBelow reports whether a node's kernelVersion ("4.19.0-26-amd64",
// "7.0.14-orbstack-…") is below major.minor. An unreadable version is not.
func kernelBelow(v string, major, minor int) bool {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(strings.TrimRightFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if err1 != nil || err2 != nil {
		return false
	}
	return ma < major || (ma == major && mi < minor)
}
