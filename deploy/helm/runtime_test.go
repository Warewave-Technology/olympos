package helm

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// Runtime detection with Falco in the agent chart
// (docs/design/runtime-security.md › Components, Acceptance and tests).

func falcoDaemonSet(t *testing.T, docs []map[string]any) appsv1.DaemonSet {
	t.Helper()
	d := find(docs, "DaemonSet", "olympos-falco")
	if d == nil {
		t.Fatal("DaemonSet olympos-falco missing")
	}
	return decode[appsv1.DaemonSet](t, d)
}

func falcoConfig(t *testing.T, docs []map[string]any) map[string]any {
	t.Helper()
	cm := decode[corev1.ConfigMap](t, find(docs, "ConfigMap", "olympos-falco-config"))
	var c map[string]any
	if err := yaml.Unmarshal([]byte(cm.Data["falco.yaml"]), &c); err != nil {
		t.Fatalf("falco.yaml: %v\n%s", err, cm.Data["falco.yaml"])
	}
	return c
}

// runtimeObjects lists what the chart renders in the runtime namespace, and
// the namespace itself.
func runtimeObjects(docs []map[string]any) []string {
	var out []string
	for _, d := range docs {
		md, _ := d["metadata"].(map[string]any)
		if md["namespace"] == "olympos-runtime" || (d["kind"] == "Namespace" && md["name"] == "olympos-runtime") {
			out = append(out, d["kind"].(string)+"/"+md["name"].(string))
		}
	}
	return out
}

func TestRuntimeOffByDefault(t *testing.T) {
	docs := render(t)
	if got := runtimeObjects(docs); len(got) != 0 {
		t.Fatalf("runtime objects rendered while runtime.enabled=false: %v", got)
	}
	if find(docs, "Role", "olympos-agent-runtime") != nil || find(docs, "DaemonSet", "olympos-falco") != nil {
		t.Fatal("runtime RBAC or DaemonSet rendered while runtime.enabled=false")
	}
}

// The agent gets one namespaced Role (pods get/list/watch, pods/log get)
// and nothing cluster-wide: its ClusterRole is the default golden file.
func TestRuntimeAgentRoleGolden(t *testing.T) {
	docs := render(t, "--set", "runtime.enabled=true")
	role := find(docs, "Role", "olympos-agent-runtime")
	if role == nil {
		t.Fatal("Role olympos-agent-runtime missing")
	}
	if ns := role["metadata"].(map[string]any)["namespace"]; ns != "olympos-runtime" {
		t.Fatalf("runtime Role namespace %v", ns)
	}
	got, _ := yaml.Marshal(map[string]any{"rules": role["rules"]})
	golden := "testdata/agent-runtime-role.golden.yaml"
	if *update {
		_ = os.WriteFile(golden, got, 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("runtime Role differs from golden. Got:\n%s", got)
	}
	b := find(docs, "RoleBinding", "olympos-agent-runtime")
	s := b["subjects"].([]any)
	if len(s) != 1 || s[0].(map[string]any)["name"] != "olympos-agent" || s[0].(map[string]any)["namespace"] != "olympos-system" {
		t.Fatalf("runtime RoleBinding subjects %v", s)
	}
	cr := find(docs, "ClusterRole", "olympos-agent-olympos-system")
	gotCR, _ := yaml.Marshal(map[string]any{"rules": cr["rules"]})
	wantCR, _ := os.ReadFile("testdata/agent-clusterrole.golden.yaml")
	if !bytes.Equal(gotCR, wantCR) {
		t.Fatal("runtime.enabled changed the agent ClusterRole")
	}
	n := 0
	for _, d := range docs {
		if k := d["kind"]; k == "Role" || k == "ClusterRole" {
			n++
		}
	}
	if want := len(filterKinds(render(t), "Role", "ClusterRole")) + 1; n != want {
		t.Fatalf("runtime.enabled must add exactly one Role: %d roles, want %d", n, want)
	}
}

func filterKinds(docs []map[string]any, kinds ...string) []map[string]any {
	var out []map[string]any
	for _, d := range docs {
		if k, _ := d["kind"].(string); slices.Contains(kinds, k) {
			out = append(out, d)
		}
	}
	return out
}

// Everything that runs privileged is fixed here: no API token, no runtime
// socket, host /proc, tracefs and three files of /etc read-only (security
// review v0.5, finding 4: not all of /etc), the least-privileged
// capabilities, the runtime's default seccomp profile, an image pinned by
// digest, and its own PSA-privileged namespace.
func TestRuntimeFalcoPod(t *testing.T) {
	docs := render(t, "--set", "runtime.enabled=true")
	ns := find(docs, "Namespace", "olympos-runtime")
	if ns == nil || ns["metadata"].(map[string]any)["labels"].(map[string]any)["pod-security.kubernetes.io/enforce"] != "privileged" {
		t.Fatal("olympos-runtime must be PSA privileged")
	}
	sa := decode[corev1.ServiceAccount](t, find(docs, "ServiceAccount", "olympos-falco"))
	if sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken {
		t.Fatal("Falco ServiceAccount must not automount a token")
	}
	for _, d := range filterKinds(docs, "RoleBinding", "ClusterRoleBinding") {
		for _, s := range d["subjects"].([]any) {
			if s.(map[string]any)["name"] == "olympos-falco" {
				t.Fatalf("%v binds the Falco ServiceAccount", d["metadata"])
			}
		}
	}
	ds := falcoDaemonSet(t, docs)
	p := ds.Spec.Template.Spec
	if p.AutomountServiceAccountToken == nil || *p.AutomountServiceAccountToken {
		t.Fatal("Falco pod must not mount a token")
	}
	if p.HostNetwork || p.HostPID || p.HostIPC {
		t.Fatal("Falco pod must not share the host network, PID or IPC namespace")
	}
	hostPaths := map[string]string{}
	for _, v := range p.Volumes {
		if v.HostPath != nil {
			hostPaths[v.Name] = v.HostPath.Path
			if strings.HasPrefix(v.Name, "host-etc-") && (v.HostPath.Type == nil || *v.HostPath.Type != corev1.HostPathFile) {
				t.Fatalf("%s must be a single file (type File)", v.Name)
			}
		}
		if v.Secret != nil || v.Projected != nil {
			t.Fatalf("Falco pod mounts %s", v.Name)
		}
	}
	if len(hostPaths) != 5 || hostPaths["host-proc"] != "/proc" || hostPaths["tracefs"] != "/sys/kernel/tracing" ||
		hostPaths["host-etc-os-release"] != "/etc/os-release" || hostPaths["host-etc-passwd"] != "/etc/passwd" || hostPaths["host-etc-group"] != "/etc/group" {
		t.Fatalf("host paths must be /proc, tracefs and /etc/{os-release,passwd,group} only (no runtime socket, not all of /etc): %v", hostPaths)
	}
	if p.SecurityContext == nil || p.SecurityContext.SeccompProfile == nil || p.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("Falco pod seccomp profile: %+v", p.SecurityContext)
	}
	if len(p.Containers) != 1 || len(p.InitContainers) != 0 {
		t.Fatal("one container, no init container (no driver download, no falcoctl)")
	}
	c := p.Containers[0]
	for _, m := range c.VolumeMounts {
		if (strings.HasPrefix(m.Name, "host-") || m.Name == "tracefs") && !m.ReadOnly {
			t.Fatalf("host mount %s must be read-only", m.Name)
		}
	}
	if len(c.Ports) != 0 {
		t.Fatal("Falco must not expose ports")
	}
	sc := c.SecurityContext
	if sc == nil || sc.Privileged == nil || *sc.Privileged || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation ||
		sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Fatalf("Falco securityContext: %+v", sc)
	}
	var add []string
	for _, a := range sc.Capabilities.Add {
		add = append(add, string(a))
	}
	if strings.Join(add, ",") != "BPF,PERFMON,SYS_RESOURCE,SYS_PTRACE" || len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" {
		t.Fatalf("Falco capabilities: %+v", sc.Capabilities)
	}
	if !strings.HasPrefix(c.Image, "docker.io/falcosecurity/falco:0.45.2@sha256:") || len(c.Image) != len("docker.io/falcosecurity/falco:0.45.2@sha256:")+64 {
		t.Fatalf("Falco image not pinned by digest: %s", c.Image)
	}

	// The documented exception for kernels where the least-privileged mode
	// does not load.
	sc = falcoDaemonSet(t, render(t, "--set", "runtime.enabled=true", "--set", "runtime.privileged=true")).Spec.Template.Spec.Containers[0].SecurityContext
	if sc.Privileged == nil || !*sc.Privileged || sc.Capabilities != nil {
		t.Fatalf("runtime.privileged=true: %+v", sc)
	}
}

// Finding 4: Falco stays off control-plane nodes unless runtime.controlPlane
// (there, host files and other pods' tokens are cluster-admin). It still
// tolerates every other taint, and the agent's sensor report follows.
func TestRuntimeControlPlane(t *testing.T) {
	agentEnv := func(docs []map[string]any) string {
		for _, e := range decode[appsv1.Deployment](t, find(docs, "Deployment", "olympos-agent")).Spec.Template.Spec.Containers[0].Env {
			if e.Name == "OLYMPOS_RUNTIME_CONTROL_PLANE" {
				return e.Value
			}
		}
		return ""
	}
	docs := render(t, "--set", "runtime.enabled=true")
	p := falcoDaemonSet(t, docs).Spec.Template.Spec
	if p.Affinity == nil || p.Affinity.NodeAffinity == nil || p.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution == nil {
		t.Fatalf("no node affinity keeps Falco off control-plane nodes: %+v", p.Affinity)
	}
	terms := p.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	var keys []string
	for _, e := range terms[0].MatchExpressions {
		if e.Operator != corev1.NodeSelectorOpDoesNotExist {
			t.Fatalf("expression %+v", e)
		}
		keys = append(keys, e.Key)
	}
	if len(terms) != 1 || strings.Join(keys, ",") != "node-role.kubernetes.io/control-plane,node-role.kubernetes.io/master" {
		t.Fatalf("node affinity %+v", terms)
	}
	if len(p.Tolerations) != 1 || p.Tolerations[0].Operator != corev1.TolerationOpExists {
		t.Fatalf("other taints are still tolerated: %+v", p.Tolerations)
	}
	if agentEnv(docs) != "false" {
		t.Fatalf("OLYMPOS_RUNTIME_CONTROL_PLANE=%q", agentEnv(docs))
	}
	docs = render(t, "--set", "runtime.enabled=true", "--set", "runtime.controlPlane=true")
	if a := falcoDaemonSet(t, docs).Spec.Template.Spec.Affinity; a != nil {
		t.Fatalf("runtime.controlPlane=true: affinity %+v", a)
	}
	if agentEnv(docs) != "true" {
		t.Fatalf("runtime.controlPlane=true: OLYMPOS_RUNTIME_CONTROL_PLANE=%q", agentEnv(docs))
	}
	// Another seccomp profile, for a runtime whose default profile stops
	// the probe.
	p = falcoDaemonSet(t, render(t, "--set", "runtime.enabled=true", "--set", "runtime.seccompProfile.type=Unconfined")).Spec.Template.Spec
	if p.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeUnconfined {
		t.Fatalf("seccompProfile %+v", p.SecurityContext.SeccompProfile)
	}
}

func TestRuntimeImageMirror(t *testing.T) {
	c := falcoDaemonSet(t, render(t, "--set", "runtime.enabled=true", "--set", "runtime.imageRepository=ghcr.io/warewave-technology/falco")).Spec.Template.Spec.Containers[0]
	def := falcoDaemonSet(t, render(t, "--set", "runtime.enabled=true")).Spec.Template.Spec.Containers[0]
	if c.Image != "ghcr.io/warewave-technology/falco"+strings.TrimPrefix(def.Image, "docker.io/falcosecurity/falco") {
		t.Fatalf("mirror must pull the same tag and digest: %s (default %s)", c.Image, def.Image)
	}
}

func TestRuntimeFalcoConfig(t *testing.T) {
	c := falcoConfig(t, render(t, "--set", "runtime.enabled=true"))
	for k, want := range map[string]any{
		"json_output": true, "json_include_output_property": false, "json_include_message_property": false,
		"time_format_iso_8601": true, "log_syslog": false,
	} {
		if c[k] != want {
			t.Errorf("%s = %v, want %v", k, c[k], want)
		}
	}
	if c["engine"].(map[string]any)["kind"] != "modern_ebpf" {
		t.Errorf("engine %v", c["engine"])
	}
	if c["webserver"].(map[string]any)["enabled"] != false {
		t.Error("the webserver listens on a port: must be off")
	}
	m := c["metrics"].(map[string]any)
	if m["enabled"] != true || m["interval"] != "5m" || m["output_rule"] != true || m["kernel_event_counters_enabled"] != true {
		t.Errorf("metrics %v", m)
	}
	plugins := c["plugins"].([]any)
	engines := plugins[0].(map[string]any)["init_config"].(map[string]any)["engines"].(map[string]any)
	for _, e := range []string{"docker", "podman", "lxc", "libvirt_lxc", "bpm"} {
		if engines[e].(map[string]any)["enabled"] != false {
			t.Errorf("container engine %s must be off", e)
		}
	}
	// containerd and cri recognize container cgroups (container.id), with a
	// socket path that cannot exist: /host holds only proc and three files
	// of etc.
	for _, e := range []string{"containerd", "cri"} {
		sockets, _ := engines[e].(map[string]any)["sockets"].([]any)
		if len(sockets) != 1 || sockets[0] != "/run/olympos/no-runtime-socket" {
			t.Errorf("container engine %s sockets %v", e, sockets)
		}
	}
	files := func(c map[string]any) (out []string) {
		for _, f := range c["rules_files"].([]any) {
			out = append(out, f.(string))
		}
		return out
	}
	if got := files(c); strings.Join(got, ",") != "/etc/falco/falco_rules.yaml,/etc/olympos/falco/rules/olympos_rules.yaml" {
		t.Fatalf("rule layers %v", got)
	}
	docs := render(t, "--set", "runtime.enabled=true", "--set", "runtime.customRulesConfigMap=erp-rules")
	if got := files(falcoConfig(t, docs)); len(got) != 3 || got[2] != "/etc/olympos/falco/custom" {
		t.Fatalf("custom rules must load last: %v", got)
	}
	found := false
	for _, v := range falcoDaemonSet(t, docs).Spec.Template.Spec.Volumes {
		if v.ConfigMap != nil && v.ConfigMap.Name == "erp-rules" {
			found = true
		}
	}
	if !found {
		t.Fatal("custom rules ConfigMap not mounted")
	}
	var fields []string
	for _, f := range c["append_output"].([]any)[0].(map[string]any)["extra_fields"].([]any) {
		fields = append(fields, f.(string))
	}
	for _, want := range []string{"proc.exepath", "proc.cmdline", "proc.pcmdline", "container.id", "fd.sip", "fd.sport", "evt.type"} {
		if !slices.Contains(fields, want) {
			t.Errorf("append_output lacks %s", want)
		}
	}
}

// The Olympos rules ship inside the chart and are what the DaemonSet loads.
func TestRuntimeOlymposRules(t *testing.T) {
	want, err := os.ReadFile("olympos-agent/files/runtime/olympos_rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cm := decode[corev1.ConfigMap](t, find(render(t, "--set", "runtime.enabled=true"), "ConfigMap", "olympos-falco-rules"))
	if cm.Data["olympos_rules.yaml"] != string(want) {
		t.Fatal("olympos-falco-rules does not hold files/runtime/olympos_rules.yaml")
	}
}

// helm upgrade --reuse-values --set runtime.enabled=true on a release older
// than runtime detection: the template fallbacks must equal values.yaml.
func TestRuntimeToleratesOldValues(t *testing.T) {
	old := oldValuesChart(t, "runtime")
	if got := runtimeObjects(renderChart(t, old)); len(got) != 0 {
		t.Fatalf("runtime objects rendered on old values: %v", got)
	}
	want := render(t, "--set", "runtime.enabled=true")
	got := renderChart(t, old, "--set", "runtime.enabled=true")
	for _, k := range [][2]string{{"DaemonSet", "olympos-falco"}, {"ConfigMap", "olympos-falco-config"}, {"Role", "olympos-agent-runtime"}, {"Namespace", "olympos-runtime"}} {
		a, _ := yaml.Marshal(find(want, k[0], k[1]))
		b, _ := yaml.Marshal(find(got, k[0], k[1]))
		if !bytes.Equal(a, b) {
			t.Errorf("%s/%s on old values differs from the defaults:\n%s", k[0], k[1], b)
		}
	}
	// An explicit empty list is kept: no tolerations at all.
	ds := falcoDaemonSet(t, render(t, "--set", "runtime.enabled=true", "--set-json", "runtime.tolerations=[]"))
	if len(ds.Spec.Template.Spec.Tolerations) != 0 {
		t.Fatalf("tolerations=[]: %v", ds.Spec.Template.Spec.Tolerations)
	}
}

func TestRuntimeKyvernoExceptionsOptIn(t *testing.T) {
	for _, d := range render(t, "--set", "runtime.enabled=true") {
		if d["kind"] == "PolicyException" {
			t.Fatalf("PolicyException rendered without opt-in: %v", d["apiVersion"])
		}
	}
	docs := render(t, "--set", "runtime.enabled=true", "--set", "runtime.kyverno.legacyException=true",
		"--set", "runtime.kyverno.policyRefs[0].name=p", "--set", "runtime.kyverno.policyRefs[0].kind=ValidatingPolicy")
	n := 0
	for _, d := range filterKinds(docs, "PolicyException") {
		if d["metadata"].(map[string]any)["namespace"] != "olympos-runtime" {
			t.Fatalf("PolicyException outside olympos-runtime: %v", d["metadata"])
		}
		n++
	}
	if n != 2 {
		t.Fatalf("want both PolicyException kinds, got %d", n)
	}
}

func TestRuntimeAgentEnv(t *testing.T) {
	env := func(extra ...string) map[string]string {
		d := decode[appsv1.Deployment](t, find(render(t, extra...), "Deployment", "olympos-agent"))
		out := map[string]string{}
		for _, e := range d.Spec.Template.Spec.Containers[0].Env {
			if strings.HasPrefix(e.Name, "OLYMPOS_RUNTIME_") {
				out[e.Name] = e.Value
			}
		}
		return out
	}
	if got := env(); len(got) != 1 || got["OLYMPOS_RUNTIME_ENABLED"] != "false" {
		t.Fatalf("default env %v", got)
	}
	got := env("--set", "runtime.enabled=true", "--set", "runtime.hostEvents=true", "--set", "runtime.maxEventsPerMinute=50")
	if got["OLYMPOS_RUNTIME_ENABLED"] != "true" || got["OLYMPOS_RUNTIME_NAMESPACE"] != "olympos-runtime" ||
		got["OLYMPOS_RUNTIME_HOST_EVENTS"] != "true" || got["OLYMPOS_RUNTIME_MAX_EVENTS_PER_MINUTE"] != "50" {
		t.Fatalf("env %v", got)
	}
	// Old values (no runtime section), then --set runtime.enabled=true.
	d := decode[appsv1.Deployment](t, find(renderChart(t, oldValuesChart(t, "runtime"), "--set", "runtime.enabled=true"), "Deployment", "olympos-agent"))
	for _, e := range d.Spec.Template.Spec.Containers[0].Env {
		if e.Name == "OLYMPOS_RUNTIME_MAX_EVENTS_PER_MINUTE" && e.Value != "600" {
			t.Fatalf("old values: %s=%s", e.Name, e.Value)
		}
	}
}

// The process baseline adds its rule layer (before the custom rules) and
// tells the agent; off by default.
func TestRuntimeBaseline(t *testing.T) {
	if _, ok := decode[corev1.ConfigMap](t, find(render(t, "--set", "runtime.enabled=true"), "ConfigMap", "olympos-falco-rules")).Data["olympos_baseline.yaml"]; ok {
		t.Fatal("baseline rules loaded by default")
	}
	docs := render(t, "--set", "runtime.enabled=true", "--set", "runtime.baseline.enabled=true", "--set", "runtime.baseline.learnDays=3", "--set", "runtime.customRulesConfigMap=mine")
	want, _ := os.ReadFile("olympos-agent/files/runtime/olympos_baseline.yaml")
	if cm := decode[corev1.ConfigMap](t, find(docs, "ConfigMap", "olympos-falco-rules")); cm.Data["olympos_baseline.yaml"] != string(want) {
		t.Fatal("olympos-falco-rules does not hold the baseline layer")
	}
	var files []string
	for _, f := range falcoConfig(t, docs)["rules_files"].([]any) {
		files = append(files, f.(string))
	}
	if strings.Join(files, ",") != "/etc/falco/falco_rules.yaml,/etc/olympos/falco/rules/olympos_rules.yaml,/etc/olympos/falco/rules/olympos_baseline.yaml,/etc/olympos/falco/custom" {
		t.Fatalf("rule layers %v", files)
	}
	env := map[string]string{}
	for _, e := range decode[appsv1.Deployment](t, find(docs, "Deployment", "olympos-agent")).Spec.Template.Spec.Containers[0].Env {
		env[e.Name] = e.Value
	}
	if env["OLYMPOS_RUNTIME_BASELINE"] != "true" || env["OLYMPOS_RUNTIME_BASELINE_LEARN_DAYS"] != "3" {
		t.Fatalf("agent env %v", env)
	}
}
