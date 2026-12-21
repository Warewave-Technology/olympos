package gateway

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
)

// TestProtoHasNoCredentialFields enforces SPEC §18: no message on the agent
// wire can carry a credential, SAS or Blob key. The bootstrap token is the
// agent's own one-time enrollment secret and is the only allowed exception.
func TestProtoHasNoCredentialFields(t *testing.T) {
	banned := []string{"password", "secret", "token", "sas", "credential", "key", "dsn", "auth"}
	allowed := map[string]bool{"olympos.v1.EnrollRequest.bootstrap_token": true,
		// The name of a ConfigMap key (F2), never its value.
		"olympos.v1.SensitiveDataItem.key": true,
		// Secret inventory (F3): names and key names, never values.
		"olympos.v1.Capabilities.secrets_inventory":  true,
		"olympos.v1.ResourceReport.secret_inventory": true,
		"olympos.v1.SecretInventoryReport.secrets":   true,
		"olympos.v1.K8sSecret.keys":                  true,
		"olympos.v1.K8sSecret.keys_unknown":          true}
	fd := pb.File_olympos_v1_gateway_proto
	msgs := fd.Messages()
	var walk func(m protoreflect.MessageDescriptor)
	walk = func(m protoreflect.MessageDescriptor) {
		fs := m.Fields()
		for i := 0; i < fs.Len(); i++ {
			f := fs.Get(i)
			full := string(f.FullName())
			name := strings.ToLower(string(f.Name()))
			if m.IsMapEntry() && f.Number() == 1 {
				// The synthetic "key" of a map entry (e.g. label keys);
				// the map field's own name is checked on its parent.
				continue
			}
			for _, b := range banned {
				if strings.Contains(name, b) && !allowed[full] {
					t.Errorf("field %s looks like a credential (%q)", full, b)
				}
			}
		}
		for i := 0; i < m.Messages().Len(); i++ {
			walk(m.Messages().Get(i))
		}
	}
	for i := 0; i < msgs.Len(); i++ {
		walk(msgs.Get(i))
	}
}

// F2: the sensitive-data report can never carry value bytes: no bytes
// fields and exactly these fields (a new field must be reviewed here).
func TestSensitiveDataReportCarriesNoValues(t *testing.T) {
	want := map[string][]string{
		"SensitiveDataItem":   {"namespace", "config_map", "key", "rule_id", "rule_description", "confidence", "value_length"},
		"SensitiveDataReport": {"rules_version", "config_maps_scanned", "items"},
		// F3: no values, no annotations.
		"K8sSecret":             {"namespace", "name", "type", "keys", "keys_unknown", "labels", "owners", "created_unix", "referenced_by"},
		"ObjectOwner":           {"api_version", "kind", "name"},
		"SecretInventoryReport": {"secrets", "truncated"},
	}
	for name, fields := range want {
		m := pb.File_olympos_v1_gateway_proto.Messages().ByName(protoreflect.Name(name))
		if m == nil {
			t.Fatalf("%s missing", name)
		}
		fs := m.Fields()
		if fs.Len() != len(fields) {
			t.Fatalf("%s has %d fields, want %v", name, fs.Len(), fields)
		}
		for i, f := range fields {
			fd := fs.Get(i)
			if string(fd.Name()) != f {
				t.Fatalf("%s field %d is %s, want %s", name, i, fd.Name(), f)
			}
			if fd.Kind() == protoreflect.BytesKind {
				t.Fatalf("%s.%s is bytes", name, f)
			}
		}
	}
}

// probe.proto carries a run's credentials, sealed (synthetic monitoring
// §6.2, decision 2): credential-like names are allowed only where the
// sealed bytes and the key they are sealed to travel, and the messages that
// carry them have exactly these fields (a new field must be reviewed here).
func TestProbeProtoFields(t *testing.T) {
	banned := []string{"password", "secret", "token", "sas", "credential", "key", "dsn", "auth"}
	allowed := map[string]bool{
		"olympos.v1.SealedCredentials.enc":        true,
		"olympos.v1.SealedCredentials.ciphertext": true,
		"olympos.v1.ProbeHello.hpke_public_key":   true,
		"olympos.v1.RunScenario.credentials":      true,
	}
	// Bytes may only be the sealed credentials, the key, the scenario (which
	// names credentials, never holds them) and the redacted excerpt.
	bytesAllowed := map[string]bool{
		"olympos.v1.SealedCredentials.enc":        true,
		"olympos.v1.SealedCredentials.ciphertext": true,
		"olympos.v1.ProbeHello.hpke_public_key":   true,
		"olympos.v1.RunScenario.scenario_json":    true,
		"olympos.v1.StepResult.response_excerpt":  true,
	}
	fd := pb.File_olympos_v1_probe_proto
	var walk func(m protoreflect.MessageDescriptor)
	walk = func(m protoreflect.MessageDescriptor) {
		fs := m.Fields()
		for i := 0; i < fs.Len(); i++ {
			f := fs.Get(i)
			full := string(f.FullName())
			name := strings.ToLower(string(f.Name()))
			for _, b := range banned {
				if strings.Contains(name, b) && !allowed[full] {
					t.Errorf("field %s looks like a credential (%q)", full, b)
				}
			}
			if f.Kind() == protoreflect.BytesKind && !bytesAllowed[full] {
				t.Errorf("field %s is bytes", full)
			}
		}
		for i := 0; i < m.Messages().Len(); i++ {
			walk(m.Messages().Get(i))
		}
	}
	for i := 0; i < fd.Messages().Len(); i++ {
		walk(fd.Messages().Get(i))
	}

	want := map[string][]string{
		"RunScenario":       {"run_id", "scenario_json", "allowlist", "credentials", "test"},
		"SealedCredentials": {"enc", "ciphertext"},
	}
	for name, fields := range want {
		m := fd.Messages().ByName(protoreflect.Name(name))
		if m == nil {
			t.Fatalf("%s missing", name)
		}
		fs := m.Fields()
		if fs.Len() != len(fields) {
			t.Fatalf("%s has %d fields, want %v", name, fs.Len(), fields)
		}
		for i, f := range fields {
			if got := string(fs.Get(i).Name()); got != f {
				t.Fatalf("%s field %d is %s, want %s", name, i, got, f)
			}
		}
	}
	if c := fd.Messages().ByName("RunScenario").Fields().ByName("credentials"); c.Message().FullName() != "olympos.v1.SealedCredentials" {
		t.Fatalf("RunScenario.credentials is %s, want SealedCredentials", c.Message().FullName())
	}
}

// Runtime detection (docs/design/runtime-security.md › Protocol): no field
// on the agent wire may carry a raw command line, an environment or Falco's
// output text (which holds the command line). Command lines travel only as
// redacted_cmdline, which the agent redacts before setting it, and the
// runtime messages have exactly these fields (a new field must be reviewed
// here).
func TestRuntimeProtoCarriesNoRawCommandLines(t *testing.T) {
	fd := pb.File_olympos_v1_gateway_proto
	var walk func(m protoreflect.MessageDescriptor)
	walk = func(m protoreflect.MessageDescriptor) {
		fs := m.Fields()
		for i := 0; i < fs.Len(); i++ {
			f := fs.Get(i)
			name := strings.ToLower(string(f.Name()))
			if (strings.Contains(name, "cmdline") || strings.Contains(name, "command")) && !strings.HasPrefix(name, "redacted_") && name != "cmdline_truncated" {
				t.Errorf("field %s looks like a raw command line", f.FullName())
			}
			for _, b := range []string{"env", "environ", "output", "argv", "args"} {
				if name == b || strings.HasPrefix(name, b+"_") || strings.HasSuffix(name, "_"+b) {
					t.Errorf("field %s looks like an environment or Falco output (%q)", f.FullName(), b)
				}
			}
		}
		for i := 0; i < m.Messages().Len(); i++ {
			walk(m.Messages().Get(i))
		}
	}
	for i := 0; i < fd.Messages().Len(); i++ {
		walk(fd.Messages().Get(i))
	}
	want := map[string][]string{
		"RuntimeProcess":  {"exe_path", "name", "pid", "ppid", "user", "uid", "redacted_cmdline", "cmdline_truncated"},
		"RuntimeAncestor": {"name", "redacted_cmdline", "cmdline_truncated"},
		"RuntimeEvent": {"event_id", "rule", "priority", "time_unix_nano", "tags", "node", "namespace", "workload_kind",
			"workload_name", "pod", "container", "image_digest", "process", "ancestors", "fields", "count"},
		"RuntimeCounters":    {"sent", "collapsed", "unmatched", "host", "malformed", "dropped_by_rule", "buffer_dropped"},
		"RuntimeEventBatch":  {"generation", "seq", "events", "counters"},
		"SensorStatus":       {"node", "state", "reason", "falco_version", "engine", "rule_layers", "kernel_version"},
		"RuntimeRuleLayer":   {"file", "sha256"},
		"SensorStatusReport": {"sensors"},
		"BaselinePair": {"namespace", "workload_kind", "workload_name", "image_digest", "exe_path", "parent_exe_path", "redacted_cmdline",
			"cmdline_truncated", "first_seen_unix_nano", "node", "pod", "container"},
		"BaselineDelta": {"pairs", "dropped"},
	}
	for name, fields := range want {
		m := fd.Messages().ByName(protoreflect.Name(name))
		if m == nil {
			t.Fatalf("%s missing", name)
		}
		fs := m.Fields()
		if fs.Len() != len(fields) {
			t.Fatalf("%s has %d fields, want %v", name, fs.Len(), fields)
		}
		for i, f := range fields {
			if got := string(fs.Get(i).Name()); got != f {
				t.Fatalf("%s field %d is %s, want %s", name, i, got, f)
			}
			if fs.Get(i).Kind() == protoreflect.BytesKind {
				t.Fatalf("%s.%s is bytes", name, f)
			}
		}
	}
}

// TestRunnerProtoFields: the restore runner's wire carries no credential but
// the enrollment token, the runner's HPKE key and the sealed password, and
// the start request has exactly these fields.
func TestRunnerProtoFields(t *testing.T) {
	banned := []string{"password", "secret", "token", "sas", "credential", "key", "dsn", "auth"}
	allowed := map[string]bool{
		"olympos.v1.RunnerEnrollRequest.bootstrap_token": true,
		"olympos.v1.RunnerHello.hpke_public_key":         true,
		"olympos.v1.StartServer.credentials":             true,
		"olympos.v1.StartServer.ingest_ca_pem":           true,
	}
	bytesAllowed := map[string]bool{
		"olympos.v1.RunnerHello.hpke_public_key":   true,
		"olympos.v1.StartServer.ingest_ca_pem":     true,
		"olympos.v1.RunnerEnrollRequest.csr_der":   true,
		"olympos.v1.RunnerEnrollResponse.cert_der": true,
		"olympos.v1.RunnerEnrollResponse.ca_der":   true,
	}
	fd := pb.File_olympos_v1_runner_proto
	var walk func(m protoreflect.MessageDescriptor)
	walk = func(m protoreflect.MessageDescriptor) {
		fs := m.Fields()
		for i := 0; i < fs.Len(); i++ {
			f := fs.Get(i)
			full := string(f.FullName())
			name := strings.ToLower(string(f.Name()))
			for _, b := range banned {
				if strings.Contains(name, b) && !allowed[full] {
					t.Errorf("field %s looks like a credential (%q)", full, b)
				}
			}
			if f.Kind() == protoreflect.BytesKind && !bytesAllowed[full] {
				t.Errorf("field %s is bytes", full)
			}
		}
		for i := 0; i < m.Messages().Len(); i++ {
			walk(m.Messages().Get(i))
		}
	}
	for i := 0; i < fd.Messages().Len(); i++ {
		walk(fd.Messages().Get(i))
	}
	want := map[string][]string{
		"StartServer":  {"run_id", "seq", "engine", "image", "limits", "credentials", "ingest_ca_pem"},
		"ServerFailed": {"run_id", "code"},
	}
	for name, fields := range want {
		m := fd.Messages().ByName(protoreflect.Name(name))
		if m == nil {
			t.Fatalf("%s missing", name)
		}
		fs := m.Fields()
		if fs.Len() != len(fields) {
			t.Fatalf("%s has %d fields, want %v", name, fs.Len(), fields)
		}
		for i, f := range fields {
			if got := string(fs.Get(i).Name()); got != f {
				t.Fatalf("%s field %d is %s, want %s", name, i, got, f)
			}
		}
	}
	if c := fd.Messages().ByName("StartServer").Fields().ByName("credentials"); c.Message().FullName() != "olympos.v1.SealedCredentials" {
		t.Fatalf("StartServer.credentials is %s, want SealedCredentials", c.Message().FullName())
	}
}

// Queues (SPEC §21.2, docs/security-model.md › Queues): the discovery
// reports carry no labels, other annotations, environment or bytes, and
// OpenQueueMonitor names a workload and a pod, never an address or a port.
// The messages have exactly these fields (a new field must be reviewed here).
func TestQueueProtoFields(t *testing.T) {
	want := map[string][]string{
		"OpenQueueMonitor": {"tunnel_id", "queue_id", "pod"},
		"QueueWorkloads":   {"workloads"},
		"QueueWorkload":    {"queue_id", "namespace", "kind", "name", "replicas", "image", "monitor_port", "display_name", "annotated", "pods"},
		"QueuePod":         {"name", "ready", "started_unix"},
		"PodAddresses":     {"addresses"},
		"PodAddress":       {"ip", "namespace", "pod", "owner_kind", "owner_name"},
	}
	fd := pb.File_olympos_v1_gateway_proto
	for name, fields := range want {
		m := fd.Messages().ByName(protoreflect.Name(name))
		if m == nil {
			t.Fatalf("%s missing", name)
		}
		fs := m.Fields()
		if fs.Len() != len(fields) {
			t.Fatalf("%s has %d fields, want %v", name, fs.Len(), fields)
		}
		for i, f := range fields {
			fd := fs.Get(i)
			if string(fd.Name()) != f {
				t.Fatalf("%s field %d is %s, want %s", name, i, fd.Name(), f)
			}
			if fd.Kind() == protoreflect.BytesKind || fd.IsMap() {
				t.Fatalf("%s.%s is bytes or a map", name, f)
			}
		}
	}
}

// Metrics (SPEC §23.2, §23.3, docs/security-model.md › Metrics): the
// discovery report carries no labels, spec or address, and OpenPrometheus
// names an instance the agent found, never an address, a port or a path.
// The messages have exactly these fields (a new field must be reviewed here).
func TestPrometheusProtoFields(t *testing.T) {
	want := map[string][]string{
		"OpenPrometheus":      {"tunnel_id", "instance_id", "max_response_bytes"},
		"PrometheusInstances": {"instances", "dropped"}, // dropped: a count (review v0.11, finding 3)
		"PrometheusInstance": {"instance_id", "kind", "namespace", "name", "service", "port", "route_prefix", "version",
			"retention", "tls", "kube_prometheus_stack", "ready_endpoints"},
	}
	fd := pb.File_olympos_v1_gateway_proto
	for name, fields := range want {
		m := fd.Messages().ByName(protoreflect.Name(name))
		if m == nil {
			t.Fatalf("%s missing", name)
		}
		fs := m.Fields()
		if fs.Len() != len(fields) {
			t.Fatalf("%s has %d fields, want %v", name, fs.Len(), fields)
		}
		for i, f := range fields {
			fd := fs.Get(i)
			if string(fd.Name()) != f {
				t.Fatalf("%s field %d is %s, want %s", name, i, fd.Name(), f)
			}
			if fd.Kind() == protoreflect.BytesKind || fd.IsMap() {
				t.Fatalf("%s.%s is bytes or a map", name, f)
			}
		}
	}
}
