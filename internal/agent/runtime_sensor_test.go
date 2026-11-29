package agent

import (
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The fixtures are real Falco 0.45.2 logs from kind-olympos-edge
// (docs/design/runtime-security.md › Checked in milestone B): running.log in
// least-privileged mode, driver-failed.log the same pod without CAP_BPF.
func falcoFixture(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile("testdata/falco/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(b), "\n")
}

func TestParseFalcoLog(t *testing.T) {
	ok := ParseFalcoLog(falcoFixture(t, "running.log"))
	if ok.Version != "0.45.2" || !ok.ProbeOpened || ok.InitError != "" || ok.BTFError {
		t.Fatalf("running.log: %+v", ok)
	}
	// The probe line is there, then the error: never running.
	bad := ParseFalcoLog(falcoFixture(t, "driver-failed.log"))
	if !bad.ProbeOpened || bad.InitError != "libpman: ring buffer map type is not supported (errno: 1 | message: Operation not permitted)" {
		t.Fatalf("driver-failed.log: %+v", bad)
	}
	// A configuration error stops Falco before the probe.
	cfg := ParseFalcoLog([]string{
		"2026-11-29T17:42:06+0000: Falco version: 0.45.2 (aarch64)",
		"2026-11-29T17:42:06+0000: Runtime error: error in plugin container init config: In <root>[engines][containerd][sockets], Value type not permitted by 'type' constraint.. Exiting.",
	})
	if cfg.ProbeOpened || !strings.HasPrefix(cfg.InitError, "Runtime error: error in plugin container init config") {
		t.Fatalf("config error: %+v", cfg)
	}
	// JSON lines (events, snapshots) are not log lines.
	if l := ParseFalcoLog([]string{`{"rule":"x","output_fields":{"proc.cmdline":"Error: errno BTF failed"}}`}); l != (FalcoLog{}) {
		t.Fatalf("JSON line parsed as log: %+v", l)
	}
}

func TestParseFalcoMetrics(t *testing.T) {
	line := `{"hostname":"olympos-edge-worker","output":"Falco metrics snapshot","output_fields":{"evt.source":"syscall",` +
		`"falco.kernel_release":"7.0.14-orbstack-00380-ga7e0a2dc9535","falco.outputs_queue_num_drops":0,` +
		`"falco.sha256_rules_file.falco_rules_yaml":"30a1a60263ab97650c851011468da03b17fc0096a7cfa3b6686eba5de73b865b",` +
		`"falco.sha256_rules_file.olympos_rules_yaml":"9eaa40a4a3de748579b70abcc53ee13d3386766916273f3c54b23224008e6e07",` +
		`"falco.version":"0.45.2","scap.engine_name":"modern_bpf","scap.evts_drop_rate_sec":0.0,"scap.n_drops":12,` +
		`"scap.n_drops_perc":0.0,"scap.n_drops_prev":5,"scap.n_evts":82,"scap.n_evts_prev":0},` +
		`"priority":"Informational","rule":"Falco internal: metrics snapshot","source":"internal","time":"2026-11-29T17:42:33.778721000Z"}`
	m, ok := ParseFalcoMetrics(line)
	if !ok || m.Version != "0.45.2" || m.Engine != "modern_bpf" || m.Drops != 7 || m.Events != 82 ||
		len(m.RuleFiles) != 2 || m.RuleFiles["olympos_rules_yaml"] != "9eaa40a4a3de748579b70abcc53ee13d3386766916273f3c54b23224008e6e07" {
		t.Fatalf("snapshot: %+v %v", m, ok)
	}
	if _, ok := ParseFalcoMetrics(`{"rule":"Terminal shell in container","output_fields":{}}`); ok {
		t.Fatal("an event parsed as a snapshot")
	}
	if _, ok := ParseFalcoMetrics("not json"); ok {
		t.Fatal("a log line parsed as a snapshot")
	}
}

func TestClassifySensor(t *testing.T) {
	now := time.Date(2026, 11, 29, 18, 0, 0, 0, time.UTC)
	node := func(kernel string) corev1.Node {
		n := corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}}
		n.Status.NodeInfo.KernelVersion = kernel
		return n
	}
	pod := func(age time.Duration, st corev1.ContainerState, restarts int32) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(now.Add(-age))},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
				{Name: "falco", State: st, RestartCount: restarts},
			}},
		}
	}
	runningSt := corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	crashSt := corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	pullSt := corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}
	okLog := ParseFalcoLog(falcoFixture(t, "running.log"))
	badLog := ParseFalcoLog(falcoFixture(t, "driver-failed.log"))
	failMsg := "libpman: ring buffer map type is not supported (errno: 1 | message: Operation not permitted)"

	for _, tc := range []struct {
		name   string
		in     SensorInput
		state  SensorState
		reason string
	}{
		{"no pod on the node", SensorInput{Node: node("6.8.0")}, SensorNotScheduled, ""},
		{"running", SensorInput{Node: node("7.0.14-orbstack-00380-ga7e0a2dc9535"), Pod: pod(time.Hour, runningSt, 0), Log: okLog}, SensorRunning, ""},
		{"running, a quiet snapshot", SensorInput{Node: node("6.8.0"), Pod: pod(time.Hour, runningSt, 0), Log: okLog, Metrics: &FalcoMetrics{}}, SensorRunning, ""},
		{"dropping", SensorInput{Node: node("6.8.0"), Pod: pod(time.Hour, runningSt, 0), Log: okLog, Metrics: &FalcoMetrics{Drops: 3}}, SensorDropping, "3 kernel drops since the previous snapshot"},
		// The probe line alone is not running.
		{"probe line, then the error", SensorInput{Node: node("6.8.0"), Pod: pod(time.Minute, runningSt, 0), Log: badLog}, SensorDriverFailed, failMsg},
		{"crash loop", SensorInput{Node: node("6.8.0"), Pod: pod(time.Minute, crashSt, 3), PreviousLog: badLog}, SensorDriverFailed, failMsg},
		{"exited", SensorInput{Node: node("6.8.0"), Pod: pod(time.Minute, corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1, Reason: "Error"}}, 0)}, SensorDriverFailed, "Error"},
		{"starting", SensorInput{Node: node("6.8.0"), Pod: pod(time.Minute, pullSt, 0)}, SensorStarting, ""},
		{"running, no probe line yet", SensorInput{Node: node("6.8.0"), Pod: pod(time.Minute, runningSt, 0)}, SensorStarting, ""},
		{"never started", SensorInput{Node: node("6.8.0"), Pod: pod(10*time.Minute, pullSt, 0)}, SensorDriverFailed, "ImagePullBackOff"},
		{"no probe line after 5 min", SensorInput{Node: node("6.8.0"), Pod: pod(10*time.Minute, runningSt, 0)}, SensorDriverFailed, "the probe did not open within 5 min"},
		{"old kernel, failing", SensorInput{Node: node("4.19.0-26-amd64"), Pod: pod(time.Minute, crashSt, 2), PreviousLog: badLog}, SensorKernelTooOld, "kernel 4.19.0-26-amd64"},
		// A Falco that runs is running, whatever the kernel says.
		{"old kernel with backported BTF, running", SensorInput{Node: node("4.18.0-553.el8_10.x86_64"), Pod: pod(time.Hour, runningSt, 0), Log: okLog}, SensorRunning, ""},
		{"BTF error", SensorInput{Node: node("5.10.0"), Pod: pod(time.Minute, crashSt, 1), PreviousLog: FalcoLog{ProbeOpened: true, BTFError: true, InitError: "libbpf: failed to find valid kernel BTF"}}, SensorKernelTooOld, "libbpf: failed to find valid kernel BTF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.in.Now = now
			got := ClassifySensor(tc.in)
			if got.Node != "n1" || got.State != tc.state || got.Reason != tc.reason {
				t.Fatalf("got %+v, want %s %q", got, tc.state, tc.reason)
			}
		})
	}
}

func TestKernelBelow(t *testing.T) {
	for v, want := range map[string]bool{
		"4.19.0-26-amd64": true, "5.4.0": true, "5.7.19": true, "5.8": false, "5.8.0-1-generic": false,
		"6.1.0-rc1": false, "7.0.14-orbstack-00380-ga7e0a2dc9535": false, "4.18.0-553.el8_10.x86_64": true,
		"": false, "garbage": false,
	} {
		if got := kernelBelow(v, 5, 8); got != want {
			t.Errorf("kernelBelow(%q) = %v, want %v", v, got, want)
		}
	}
}
