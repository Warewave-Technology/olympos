// Package helm tests the rendered Helm charts (SPEC §18: agent RBAC matches
// §4.2 exactly — golden file; bench RBAC only when enabled).
package helm

import (
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"github.com/Warewave-Technology/olympos/internal/config"
)

var update = flag.Bool("update", false, "rewrite golden files")

func render(t *testing.T, extra ...string) []map[string]any {
	t.Helper()
	return renderChart(t, "olympos-agent", extra...)
}

// renderChart renders an agent chart directory (a copy, for old values).
func renderChart(t *testing.T, chart string, extra ...string) []map[string]any {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	args := append([]string{"template", "a", chart, "--namespace", "olympos-system",
		"--set", "server=gw.example:8443", "--set", "bootstrapToken=olyb_x",
		"--set", "serverCA=" + base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"))}, extra...)
	cmd := exec.Command("helm", args...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr.String())
	}
	var docs []map[string]any
	dec := utilyaml.NewYAMLOrJSONDecoder(&out, 4096)
	for {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			break
		}
		if m != nil {
			docs = append(docs, m)
		}
	}
	return docs
}

func find(docs []map[string]any, kind, name string) map[string]any {
	for _, d := range docs {
		md, _ := d["metadata"].(map[string]any)
		if d["kind"] == kind && md["name"] == name {
			return d
		}
	}
	return nil
}

func rules(t *testing.T, doc map[string]any) []rbacv1.PolicyRule {
	t.Helper()
	b, _ := yaml.Marshal(doc)
	var r rbacv1.ClusterRole
	if err := yaml.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r.Rules
}

func TestAgentClusterRoleGolden(t *testing.T) {
	docs := render(t)
	cr := find(docs, "ClusterRole", "olympos-agent-olympos-system")
	if cr == nil {
		t.Fatal("ClusterRole missing")
	}
	got, _ := yaml.Marshal(map[string]any{"rules": cr["rules"]})
	golden := "testdata/agent-clusterrole.golden.yaml"
	if *update {
		_ = os.WriteFile(golden, got, 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("agent ClusterRole differs from golden (SPEC §4.2). Got:\n%s", got)
	}
	for _, r := range rules(t, cr) {
		for _, res := range r.Resources {
			if res == "secrets" || strings.Contains(res, "/exec") || strings.Contains(res, "/attach") || strings.Contains(res, "/portforward") {
				t.Errorf("forbidden resource %q in ClusterRole", res)
			}
		}
		for _, v := range r.Verbs {
			if v != "get" && v != "list" && v != "watch" {
				t.Errorf("write verb %q in ClusterRole", v)
			}
		}
	}
}

// F3: the opt-in Secret inventory adds exactly secrets list/watch (no get)
// and nothing else; off by default (the default golden has no secrets).
func TestAgentSecretsInventoryRBAC(t *testing.T) {
	cr := find(render(t, "--set", "secretsInventory.enabled=true"), "ClusterRole", "olympos-agent-olympos-system")
	got, _ := yaml.Marshal(map[string]any{"rules": cr["rules"]})
	golden := "testdata/agent-clusterrole-secrets.golden.yaml"
	if *update {
		_ = os.WriteFile(golden, got, 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("agent ClusterRole (secretsInventory) differs from golden. Got:\n%s", got)
	}
	n := 0
	for _, r := range rules(t, cr) {
		for _, res := range r.Resources {
			if res == "secrets" {
				n++
				if strings.Join(r.Verbs, ",") != "list,watch" || len(r.ResourceNames) != 0 {
					t.Fatalf("secrets rule must be list/watch only: %+v", r)
				}
			}
		}
	}
	if n != 1 {
		t.Fatalf("secrets rules: %d", n)
	}
}

// The agent's Role names its own identity Secret and, with the probe
// enabled (the default), the probe's, which it keeps (synthetic monitoring
// decision 1): nothing else, and no list/watch/create/delete.
func TestAgentIdentitySecretOnly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra []string
		want  []string
	}{
		{"probe enabled", nil, []string{"olympos-agent-identity", "olympos-probe-identity"}},
		{"probe disabled", []string{"--set", "probe.enabled=false"}, []string{"olympos-agent-identity"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := find(render(t, tc.extra...), "Role", "olympos-agent-identity")
			if role == nil {
				t.Fatal("identity Role missing")
			}
			rs := rules(t, role)
			if len(rs) != 1 || strings.Join(rs[0].ResourceNames, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("identity Role must name exactly %v: %+v", tc.want, rs)
			}
			if strings.Join(rs[0].Resources, ",") != "secrets" || len(rs[0].APIGroups) != 1 || rs[0].APIGroups[0] != "" {
				t.Fatalf("identity Role must be for core secrets only: %+v", rs[0])
			}
			for _, v := range rs[0].Verbs {
				if v == "list" || v == "watch" || v == "create" || v == "delete" {
					t.Fatalf("identity Role verb %q not allowed", v)
				}
			}
		})
	}
}

// #59: with identity.manageSecrets=false (Argo CD, Flux) the chart renders
// neither identity Secret, so a sync cannot write a spent bootstrap token
// or replace an enrolled certificate, and it needs no bootstrapToken. The
// Role, its binding and the CA stay; the probe's Secret volume is optional.
func TestIdentitySecretsNotManaged(t *testing.T) {
	ca := base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"))
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	out, err := exec.Command("helm", "template", "a", "olympos-agent", "--namespace", "olympos-system",
		"--set", "server=gw.example:8443", "--set", "serverCA="+ca, "--set", "identity.manageSecrets=false").CombinedOutput()
	if err != nil {
		t.Fatalf("no bootstrapToken with manageSecrets=false: %v\n%s", err, out)
	}
	docs := render(t, "--set", "identity.manageSecrets=false")
	for _, name := range []string{"olympos-agent-identity", "olympos-probe-identity"} {
		if find(docs, "Secret", name) != nil {
			t.Errorf("Secret %s rendered with manageSecrets=false", name)
		}
	}
	if find(docs, "Role", "olympos-agent-identity") == nil || find(docs, "RoleBinding", "olympos-agent-identity") == nil ||
		find(docs, "ConfigMap", "olympos-agent-ca") == nil {
		t.Fatal("the Role, its binding and the CA ConfigMap must stay")
	}
	vols := probeDeployment(t, docs).Spec.Template.Spec.Volumes
	for _, v := range vols {
		if v.Name == "identity" && (v.Projected == nil || v.Projected.Sources[0].Secret.Optional == nil || !*v.Projected.Sources[0].Secret.Optional) {
			t.Fatalf("the probe's identity volume must stay optional: %+v", v)
		}
	}
	// The default is unchanged: plain Helm manages both Secrets.
	for _, name := range []string{"olympos-agent-identity", "olympos-probe-identity"} {
		if find(render(t), "Secret", name) == nil {
			t.Errorf("Secret %s missing by default", name)
		}
	}
}

func TestBenchRBACOnlyWhenEnabled(t *testing.T) {
	if find(render(t), "Role", "olympos-agent-bench") != nil {
		t.Fatal("bench RBAC rendered while bench.enabled=false")
	}
	docs := render(t, "--set", "bench.enabled=true")
	role := find(docs, "Role", "olympos-agent-bench")
	if role == nil {
		t.Fatal("bench Role missing when enabled")
	}
	md := role["metadata"].(map[string]any)
	if md["namespace"] != "olympos-bench" {
		t.Fatalf("bench Role namespace %v", md["namespace"])
	}
	ns := find(docs, "Namespace", "olympos-bench")
	if ns == nil || ns["metadata"].(map[string]any)["labels"].(map[string]any)["pod-security.kubernetes.io/enforce"] != "privileged" {
		t.Fatal("olympos-bench namespace must be PSA privileged")
	}
}

func TestAgentPodHardening(t *testing.T) {
	d := find(render(t), "Deployment", "olympos-agent")
	b, _ := yaml.Marshal(d)
	s := string(b)
	for _, want := range []string{"runAsNonRoot: true", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "type: RuntimeDefault", "- ALL"} {
		if !strings.Contains(s, want) {
			t.Errorf("agent Deployment missing %q", want)
		}
	}
	if strings.Contains(s, "containerPort") {
		t.Error("agent must not expose ports")
	}
}

func TestAgentBindingSubject(t *testing.T) {
	b := find(render(t), "ClusterRoleBinding", "olympos-agent-olympos-system")
	if b == nil {
		t.Fatal("binding missing")
	}
	s := b["subjects"].([]any)[0].(map[string]any)
	if s["name"] != "olympos-agent" || s["namespace"] != "olympos-system" {
		t.Fatalf("binding subject %v", s)
	}
}

func TestBenchKyvernoExceptionsOptIn(t *testing.T) {
	docs := render(t, "--set", "bench.enabled=true")
	for _, d := range docs {
		if d["kind"] == "PolicyException" {
			t.Fatalf("PolicyException rendered without opt-in: %v", d["apiVersion"])
		}
	}
	docs = render(t, "--set", "bench.enabled=true", "--set", "bench.kyverno.policyRefs[0].name=p", "--set", "bench.kyverno.policyRefs[0].kind=ValidatingPolicy")
	found := false
	for _, d := range docs {
		if d["kind"] == "PolicyException" && d["apiVersion"] == "policies.kyverno.io/v1" {
			found = true
		}
	}
	if !found {
		t.Fatal("policies.kyverno.io/v1 PolicyException missing")
	}
}

// Values from an older release (helm upgrade --reuse-values) lack newer keys.
func TestBenchToleratesOldValues(t *testing.T) {
	render(t, "--set", "bench.enabled=true", "--set", "bench.kyverno=null")
}

func renderServer(t *testing.T, extra ...string) ([]map[string]any, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	cmd := exec.Command("helm", append([]string{"template", "o", "olympos-server", "--namespace", "olympos"}, extra...)...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, errors.New(stderr.String())
	}
	var docs []map[string]any
	dec := utilyaml.NewYAMLOrJSONDecoder(&out, 4096)
	for {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			break
		}
		if m != nil {
			docs = append(docs, m)
		}
	}
	return docs, nil
}

// #59: the bundled PostgreSQL's password from an existing Secret. helm
// template cannot look up, so without it every GitOps render generates a
// new password; with it the render holds no password at all, and both the
// database and the server read the named Secret.
func TestServerPostgreSQLExistingSecret(t *testing.T) {
	a, err := renderServer(t)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := renderServer(t)
	pw := func(docs []map[string]any) any {
		return find(docs, "Secret", "o-postgresql")["data"].(map[string]any)["password"]
	}
	if pw(a) == pw(b) {
		t.Fatal("expected a generated password per render without existingSecret (the problem this value solves)")
	}
	docs, err := renderServer(t, "--set", "postgresql.existingSecret=olympos-db")
	if err != nil {
		t.Fatal(err)
	}
	if find(docs, "Secret", "o-postgresql") != nil {
		t.Fatal("existingSecret: the chart must render no password Secret")
	}
	for _, k := range [][2]string{{"StatefulSet", "o-postgresql"}, {"Deployment", "o"}} {
		y, _ := yaml.Marshal(find(docs, k[0], k[1]))
		if !strings.Contains(string(y), "secretName: olympos-db") || strings.Contains(string(y), "secretName: o-postgresql") {
			t.Fatalf("%s %s must read the existing Secret:\n%s", k[0], k[1], y)
		}
	}
}

// F5: single replica by default, a second one only when explicitly enabled.
func TestServerSingleReplica(t *testing.T) {
	docs, err := renderServer(t)
	if err != nil {
		t.Fatal(err)
	}
	dep := find(docs, "Deployment", "o")
	spec, _ := dep["spec"].(map[string]any)
	if spec["replicas"] != float64(1) && spec["replicas"] != int64(1) && spec["replicas"] != 1 {
		t.Fatalf("replicas: %v", spec["replicas"])
	}
	if st, _ := spec["strategy"].(map[string]any); st["type"] != "Recreate" {
		t.Fatalf("strategy: %v", spec["strategy"])
	}
	cm := find(docs, "ConfigMap", "o-config")
	if data, _ := cm["data"].(map[string]any); !strings.Contains(data["config.yaml"].(string), "multiReplica: false") {
		t.Fatalf("config: %v", data["config.yaml"])
	}
	if _, err := renderServer(t, "--set", "replicas=2"); err == nil || !strings.Contains(err.Error(), "single replica") {
		t.Fatalf("replicas=2 must fail: %v", err)
	}
	docs, err = renderServer(t, "--set", "replicas=2", "--set", "experimental.multiReplica=true")
	if err != nil {
		t.Fatal(err)
	}
	if spec, _ := find(docs, "Deployment", "o")["spec"].(map[string]any); spec["strategy"] != nil {
		t.Fatalf("multiReplica keeps the rolling update: %v", spec["strategy"])
	}
}

// F17: the bundled PostgreSQL by default; only the server may reach it.
func TestServerBundledPostgreSQL(t *testing.T) {
	docs, err := renderServer(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range [][2]string{{"StatefulSet", "o-postgresql"}, {"Service", "o-postgresql"}, {"Secret", "o-postgresql"}, {"NetworkPolicy", "o-postgresql"}} {
		if find(docs, k[0], k[1]) == nil {
			t.Fatalf("%s %s missing", k[0], k[1])
		}
	}
	sts, _ := yaml.Marshal(find(docs, "StatefulSet", "o-postgresql"))
	if !strings.Contains(string(sts), "@sha256:") || !strings.Contains(string(sts), "scram-sha-256") {
		t.Fatalf("postgres image must be pinned by digest and use SCRAM:\n%s", sts)
	}
	np, _ := yaml.Marshal(find(docs, "NetworkPolicy", "o-postgresql"))
	if !strings.Contains(string(np), "app.kubernetes.io/name: olympos-server") {
		t.Fatalf("network policy must admit only the server:\n%s", np)
	}
	cfg := find(docs, "ConfigMap", "o-config")["data"].(map[string]any)["config.yaml"].(string)
	if !strings.Contains(cfg, "dsn: postgres://olympos@o-postgresql.olympos.svc:5432/olympos") || !strings.Contains(cfg, "passwordFile: /etc/olympos/db/password") {
		t.Fatalf("config: %s", cfg)
	}
	docs, err = renderServer(t, "--set", "postgresql.bundled=false", "--set", "olympos.database.dsnRef=kv://kv/dsn")
	if err != nil {
		t.Fatal(err)
	}
	if find(docs, "StatefulSet", "o-postgresql") != nil {
		t.Fatal("external database: no bundled PostgreSQL")
	}
	if _, err := renderServer(t, "--set", "olympos.database.dsnRef=kv://kv/dsn"); err == nil {
		t.Fatal("bundled + dsnRef must fail")
	}
}

// The chart owns listen ports, experimental and (with gatewayTLSSecret) the
// gateway certificate files, and merges them with what the user sets: a
// section written twice is a duplicate key and the server does not start.
func TestServerConfigMergesUserSections(t *testing.T) {
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte(`gatewayTLSSecret: gw
olympos:
  listen: {http: ":9999", tlsCertFile: /etc/olympos/ui/tls.crt, tlsKeyFile: /etc/olympos/ui/tls.key}
  gateway: {extraSANs: [gw.example]}
  experimental: {multiReplica: false}
  auth: {mode: entra}
  entra: {tenantID: 00000000-0000-0000-0000-0000000000aa, clientID: app, clientSecretRef: "kv://kv-test/oidc"}
  keyVault: {name: kv-test}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	docs, err := renderServer(t, "-f", values)
	if err != nil {
		t.Fatal(err)
	}
	cm := find(docs, "ConfigMap", "o-config")
	if cm == nil {
		t.Fatal("no config ConfigMap")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(cm["data"].(map[string]any)["config.yaml"].(string)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path) // fails on a duplicate key
	if err != nil {
		t.Fatalf("server cannot load the rendered config: %v", err)
	}
	if cfg.Listen.HTTP != ":8080" || cfg.Listen.Metrics != ":9090" {
		t.Errorf("listen ports must match the container ports: %+v", cfg.Listen)
	}
	if cfg.Listen.TLSCertFile != "/etc/olympos/ui/tls.crt" || cfg.Listen.TLSKeyFile != "/etc/olympos/ui/tls.key" {
		t.Errorf("UI TLS files dropped: %+v", cfg.Listen)
	}
	if cfg.Gateway.TLSCertFile != "/etc/olympos/gateway-tls/tls.crt" || len(cfg.Gateway.ExtraSANs) != 1 {
		t.Errorf("gateway: %+v", cfg.Gateway)
	}
}

func TestServerExternalDatabaseNeedsDSN(t *testing.T) {
	if _, err := renderServer(t, "--set", "postgresql.bundled=false"); err == nil || !strings.Contains(err.Error(), "needs olympos.database.dsnRef") {
		t.Fatalf("external database without a DSN must fail to render: %v", err)
	}
	if _, err := renderServer(t, "--set", "postgresql.bundled=false", "--set", "olympos.database.dsnRef=kv://v/dsn"); err != nil {
		t.Fatal(err)
	}
}

// serverConfig loads the config.yaml a render produced, through the server's
// own loader (so a duplicate key or a failed validation fails the test).
func serverConfig(t *testing.T, docs []map[string]any) *config.Server {
	t.Helper()
	cm := find(docs, "ConfigMap", "o-config")
	if cm == nil {
		t.Fatal("no config ConfigMap")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(cm["data"].(map[string]any)["config.yaml"].(string)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("server cannot load the rendered config: %v", err)
	}
	return cfg
}

// #62: the ingest endpoint of native ClickHouse backups is on only with
// olympos.ingest.url. Then: a fourth container port with its own Service, a
// spill volume sized from ingest.maxRuns, and an optional certificate Secret.
func TestServerIngestPort(t *testing.T) {
	login := []string{"--set", "olympos.auth.mode=entra", "--set", "olympos.entra.tenantID=00000000-0000-0000-0000-0000000000aa", "--set", "olympos.entra.clientID=app",
		"--set", "olympos.keyVault.name=kv-test"}
	const ingestURL = "https://o-ingest.olympos.svc:9444"
	has := func(docs []map[string]any) (port bool) {
		spec := find(docs, "Deployment", "o")["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		for _, p := range spec["containers"].([]any)[0].(map[string]any)["ports"].([]any) {
			port = port || p.(map[string]any)["name"] == "ingest"
		}
		return port
	}
	// Off by default: no port, no Service, no volumes, no endpoint in the config.
	off, err := renderServer(t, login...)
	if err != nil {
		t.Fatal(err)
	}
	y, _ := yaml.Marshal(find(off, "Deployment", "o"))
	if has(off) || find(off, "Service", "o-ingest") != nil || strings.Contains(string(y), "ingest-") {
		t.Errorf("without olympos.ingest.url the chart renders no ingest port, Service or volume:\n%s", y)
	}
	if cfg := serverConfig(t, off); cfg.IngestEnabled() {
		t.Errorf("config without olympos.ingest.url: %+v", cfg.Ingest)
	}
	// ingestTLSSecret alone changes nothing.
	if docs, err := renderServer(t, append(login, "--set", "ingestTLSSecret=ing")...); err != nil || has(docs) {
		t.Errorf("ingestTLSSecret without the URL: %v", err)
	}

	docs, err := renderServer(t, append(login, "--set", "olympos.ingest.url="+ingestURL)...)
	if err != nil {
		t.Fatal(err)
	}
	spec := find(docs, "Deployment", "o")["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	container := spec["containers"].([]any)[0].(map[string]any)
	var port any
	for _, p := range container["ports"].([]any) {
		if p.(map[string]any)["name"] == "ingest" {
			port = p.(map[string]any)["containerPort"]
		}
	}
	if port != float64(9444) && port != int64(9444) {
		t.Errorf("container port ingest: %v", port)
	}
	svc := find(docs, "Service", "o-ingest")
	if svc == nil {
		t.Fatal("no Service o-ingest")
	}
	sp := svc["spec"].(map[string]any)["ports"].([]any)[0].(map[string]any)
	if sp["name"] != "ingest" || (sp["port"] != float64(9444) && sp["port"] != int64(9444)) || sp["targetPort"] != "ingest" {
		t.Errorf("Service port: %v", sp)
	}
	volume := func(docs []map[string]any, name string) map[string]any {
		spec := find(docs, "Deployment", "o")["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		for _, v := range spec["volumes"].([]any) {
			if v.(map[string]any)["name"] == name {
				return v.(map[string]any)
			}
		}
		return nil
	}
	mountPath := func(docs []map[string]any, name string) string {
		spec := find(docs, "Deployment", "o")["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		for _, m := range spec["containers"].([]any)[0].(map[string]any)["volumeMounts"].([]any) {
			if m.(map[string]any)["name"] == name {
				return m.(map[string]any)["mountPath"].(string)
			}
		}
		return ""
	}
	limit := func(docs []map[string]any) any {
		v := volume(docs, "ingest-spill")
		if v == nil {
			return nil
		}
		return v["emptyDir"].(map[string]any)["sizeLimit"]
	}
	// maxRuns x 1Gi per run, plus 1Gi.
	if got := limit(docs); got != "5Gi" {
		t.Errorf("spill sizeLimit with the default 4 runs: %v, want 5Gi", got)
	}
	if got := mountPath(docs, "ingest-spill"); got != "/var/lib/olympos/ingest-spill" {
		t.Errorf("spill mount: %q", got)
	}
	if volume(docs, "ingest-tls") != nil || mountPath(docs, "ingest-tls") != "" {
		t.Error("no ingest-tls volume without ingestTLSSecret")
	}
	cfg := serverConfig(t, docs)
	if cfg.Listen.Ingest != ":9444" || cfg.Ingest.SpillDir != "/var/lib/olympos/ingest-spill" || cfg.Ingest.MaxRuns != 4 || cfg.Ingest.MaxRunBytes != 0 {
		t.Errorf("config: listen %q, %+v", cfg.Listen.Ingest, cfg.Ingest)
	}
	if cfg.Ingest.URL != ingestURL || !cfg.IngestEnabled() {
		t.Errorf("ingest.url: %q", cfg.Ingest.URL)
	}
	if cfg.Ingest.TLSCertFile != "" {
		t.Errorf("no certificate files without ingestTLSSecret: %+v", cfg.Ingest)
	}

	docs, err = renderServer(t, append(login, "--set", "olympos.ingest.maxRuns=8", "--set", "olympos.ingest.url=https://ingest.example:9444",
		"--set", "ingestTLSSecret=ing", "--set", "olympos.ingest.maxRunBytes=536870912000")...)
	if err != nil {
		t.Fatal(err)
	}
	if got := limit(docs); got != "9Gi" {
		t.Errorf("spill sizeLimit with 8 runs: %v, want 9Gi", got)
	}
	if v := volume(docs, "ingest-tls"); v == nil || v["secret"].(map[string]any)["secretName"] != "ing" {
		t.Errorf("ingest-tls volume: %v", v)
	}
	if got := mountPath(docs, "ingest-tls"); got != "/etc/olympos/ingest-tls" {
		t.Errorf("ingest-tls mount: %q", got)
	}
	cfg = serverConfig(t, docs)
	if cfg.Ingest.MaxRuns != 8 || cfg.Ingest.MaxRunBytes != 500<<30 || cfg.Ingest.URL != "https://ingest.example:9444" ||
		cfg.Ingest.TLSCertFile != "/etc/olympos/ingest-tls/tls.crt" || cfg.Ingest.TLSKeyFile != "/etc/olympos/ingest-tls/tls.key" {
		t.Errorf("config: %+v", cfg.Ingest)
	}
}

// auth.mode (local-auth decision 7): local when nothing of Entra is set; an
// explicit mode passes through; Entra settings without a mode fail, so an
// Entra install upgraded to v0.5 does not silently switch to local accounts.
func TestServerAuthMode(t *testing.T) {
	config := func(docs []map[string]any) string {
		return find(docs, "ConfigMap", "o-config")["data"].(map[string]any)["config.yaml"].(string)
	}
	docs, err := renderServer(t)
	if err != nil {
		t.Fatal(err)
	}
	if c := config(docs); !strings.Contains(c, "auth:\n    mode: local") {
		t.Fatalf("default: want auth.mode local:\n%s", c)
	}
	docs, err = renderServer(t, "--set", "olympos.auth.mode=entra", "--set", "olympos.entra.tenantID=t", "--set", "olympos.entra.clientID=c")
	if err != nil {
		t.Fatal(err)
	}
	if c := config(docs); !strings.Contains(c, "mode: entra") {
		t.Fatalf("explicit entra:\n%s", c)
	}
	for _, set := range []string{"olympos.entra.tenantID=t", "olympos.entra.clientID=c", "olympos.bootstrapAdmins={9a2f}"} {
		if _, err := renderServer(t, "--set", set); err == nil || !strings.Contains(err.Error(), "olympos.auth.mode is not set") {
			t.Fatalf("%s without auth.mode must fail: %v", set, err)
		}
	}
	if _, err := renderServer(t, "--set", "olympos.auth.mode=oidc"); err == nil || !strings.Contains(err.Error(), "must be local or entra") {
		t.Fatalf("unknown mode must fail: %v", err)
	}
}

// Finding 6 of the v0.7 security review: a restore runner's source CIDR and
// the duplicate-connection alert match the address the gateway sees. Behind
// a LoadBalancer with externalTrafficPolicy Cluster that is a node's address,
// so the policy is a value: Cluster by default (unchanged), Local to keep the
// client's address. Kubernetes accepts the field only on LoadBalancer and
// NodePort Services.
func TestServerGatewayExternalTrafficPolicy(t *testing.T) {
	policy := func(docs []map[string]any) any {
		svc := find(docs, "Service", "o-gateway")
		if svc == nil {
			t.Fatal("no Service o-gateway")
		}
		return svc["spec"].(map[string]any)["externalTrafficPolicy"]
	}
	docs, err := renderServer(t)
	if err != nil {
		t.Fatal(err)
	}
	if p := policy(docs); p != "Cluster" {
		t.Errorf("default: want externalTrafficPolicy Cluster, got %v", p)
	}
	for _, typ := range []string{"LoadBalancer", "NodePort"} {
		docs, err = renderServer(t, "--set", "gatewayService.type="+typ, "--set", "gatewayService.externalTrafficPolicy=Local")
		if err != nil {
			t.Fatal(err)
		}
		if p := policy(docs); p != "Local" {
			t.Errorf("%s with Local: got %v", typ, p)
		}
	}
	docs, err = renderServer(t, "--set", "gatewayService.type=ClusterIP")
	if err != nil {
		t.Fatal(err)
	}
	if p := policy(docs); p != nil {
		t.Errorf("ClusterIP: the field must not be rendered, got %v", p)
	}
	if _, err := renderServer(t, "--set", "gatewayService.type=ClusterIP", "--set", "gatewayService.externalTrafficPolicy=Local"); err == nil ||
		!strings.Contains(err.Error(), "needs gatewayService.type LoadBalancer or NodePort") {
		t.Errorf("Local on ClusterIP must fail: %v", err)
	}
	if _, err := renderServer(t, "--set", "gatewayService.externalTrafficPolicy=local"); err == nil ||
		!strings.Contains(err.Error(), "must be Cluster or Local") {
		t.Errorf("an unknown policy must fail: %v", err)
	}
}

// A stop takes up to about 45 seconds (20 s of HTTP shutdown, then 15 + 6 +
// 4 s): the pod gets 60 s, like the systemd unit's TimeoutStopSec, not
// Kubernetes' default of 30.
func TestServerTerminationGracePeriod(t *testing.T) {
	grace := func(extra ...string) any {
		t.Helper()
		docs, err := renderServer(t, extra...)
		if err != nil {
			t.Fatal(err)
		}
		spec, _ := find(docs, "Deployment", "o")["spec"].(map[string]any)
		tpl, _ := spec["template"].(map[string]any)
		pod, _ := tpl["spec"].(map[string]any)
		return pod["terminationGracePeriodSeconds"]
	}
	if g := grace(); g != float64(60) && g != int64(60) && g != 60 {
		t.Fatalf("terminationGracePeriodSeconds: %v, want 60", g)
	}
	if g := grace("--set", "terminationGracePeriodSeconds=90"); g != float64(90) && g != int64(90) && g != 90 {
		t.Fatalf("terminationGracePeriodSeconds with a value: %v, want 90", g)
	}
}

// The server's GOMEMLIMIT is goMemLimitPercent of its memory limit, or
// goMemLimit, or nothing (docs/security-review-v0.9.md finding 13: without
// it the heap may grow to about twice what is live).
func TestServerGoMemLimit(t *testing.T) {
	env := func(extra ...string) string {
		t.Helper()
		docs, err := renderServer(t, extra...)
		if err != nil {
			t.Fatal(err)
		}
		spec := find(docs, "Deployment", "o")["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		for _, c := range spec["containers"].([]any) {
			for _, e := range c.(map[string]any)["env"].([]any) {
				if e := e.(map[string]any); e["name"] == "GOMEMLIMIT" {
					return e["value"].(string)
				}
			}
		}
		return ""
	}
	for _, c := range []struct {
		set  []string
		want string
	}{
		{nil, "819MiB"},
		{[]string{"--set", "resources.limits.memory=2Gi"}, "1638MiB"},
		{[]string{"--set", "resources.limits.memory=1500M"}, "1144MiB"},
		{[]string{"--set", "resources.limits.memory=1.5Gi"}, "1228MiB"},
		{[]string{"--set", "resources.limits.memory=1073741824"}, "819MiB"},
		{[]string{"--set", "goMemLimitPercent=50"}, "512MiB"},
		{[]string{"--set", "goMemLimit=700MiB"}, "700MiB"},
		{[]string{"--set", "goMemLimitPercent=0"}, ""},
		{[]string{"--set", "resources.limits=null"}, ""},
		// Held to 100 % (docs/security-review-v0.9.md finding 21).
		{[]string{"--set", "goMemLimitPercent=150"}, "1024MiB"},
		{[]string{"--set", "goMemLimitPercent=7"}, "71MiB"},
		{[]string{"--set", "goMemLimit=2GiB"}, "2GiB"},
		{[]string{"--set", "goMemLimit=838860800B"}, "838860800B"},
		{[]string{"--set", "goMemLimit=off"}, "off"},
		{[]string{"--set", "goMemLimit=64MiB"}, "64MiB"},
		{[]string{"--set", "goMemLimit=1024TiB"}, "1024TiB"},
		// --set passes 80.9 as text, and a values file as a number: both
		// are a percentage, as in rc.5 (docs/security-review-v0.9.md
		// finding 28).
		{[]string{"--set", "goMemLimitPercent=80.9"}, "828MiB"},
		{[]string{"--set-json", "goMemLimitPercent=80.9"}, "828MiB"},
		{[]string{"--set-string", "goMemLimitPercent=80"}, "819MiB"},
		{[]string{"--set", "goMemLimitPercent=-5"}, ""},
		{[]string{"--set", "goMemLimitPercent=0.5", "--set", "resources.limits.memory=64Gi"}, "327MiB"},
	} {
		if got := env(c.set...); got != c.want {
			t.Errorf("%v: GOMEMLIMIT %q, want %q", c.set, got, c.want)
		}
	}
	// Kubernetes' units, or none (bytes), would crash-loop the server or
	// keep its garbage collector running: the install fails and says why.
	for _, v := range []string{"800Mi", "1Gi", "800M", "800", "1.5GiB", "800 MiB", "-1MiB", "99999999999999999999MiB"} {
		_, err := renderServer(t, "--set-string", "goMemLimit="+v)
		if err == nil || !strings.Contains(err.Error(), "is not a Go memory limit") {
			t.Errorf("goMemLimit=%s: %v", v, err)
		}
	}
	// So small that the garbage collector would run almost all the time,
	// or more than the runtime reads (finding 28).
	for v, want := range map[string]string{"0B": "under 64MiB", "1B": "under 64MiB", "512KiB": "under 64MiB", "63MiB": "under 64MiB",
		"67108863B": "under 64MiB", "1025TiB": "over 1024TiB", "9999999999999999TiB": "over 1024TiB"} {
		_, err := renderServer(t, "--set-string", "goMemLimit="+v)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("goMemLimit=%s: %v", v, err)
		}
	}
	for _, set := range [][]string{{"--set", "goMemLimitPercent=true"}, {"--set", "goMemLimitPercent=abc"},
		{"--set-string", "goMemLimitPercent=80%"}} {
		_, err := renderServer(t, set...)
		if err == nil || !strings.Contains(err.Error(), "is not a number") {
			t.Errorf("%v: %v", set, err)
		}
	}
	for _, set := range [][]string{{"--set", "goMemLimitPercent=1"}, {"--set", "resources.limits.memory=64Mi"}} {
		_, err := renderServer(t, set...)
		if err == nil || !strings.Contains(err.Error(), "under 64MiB") {
			t.Errorf("%v: %v", set, err)
		}
	}
}

// Metrics (SPEC §4.2, §23.2): of the Prometheus Operator's API group the
// agent reads prometheuses with list and watch, never get, and nothing else.
func TestAgentMetricsRBAC(t *testing.T) {
	cr := find(render(t), "ClusterRole", "olympos-agent-olympos-system")
	if cr == nil {
		t.Fatal("ClusterRole missing")
	}
	n := 0
	for _, r := range rules(t, cr) {
		for _, g := range r.APIGroups {
			if g != "monitoring.coreos.com" {
				continue
			}
			n++
			if strings.Join(r.Resources, ",") != "prometheuses" || strings.Join(r.Verbs, ",") != "list,watch" {
				t.Fatalf("monitoring.coreos.com rule: %v %v", r.Resources, r.Verbs)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d monitoring.coreos.com rules, want 1", n)
	}
}
