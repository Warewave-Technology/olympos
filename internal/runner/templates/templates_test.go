package templates

import (
	"strings"
	"testing"
)

func TestRenderClickHouseConfig(t *testing.T) {
	b, err := RenderClickHouseConfig(1000)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"<listen_host>127.0.0.1</listen_host>",
		"<max_server_memory_usage>900</max_server_memory_usage>",
		"<replica>r1</replica>", "<shard>s1</shard>",
		"<tcp_port>9181</tcp_port>",
		"<host>127.0.0.1</host>\n            <port>9181</port>",
		// Logs to the console only, which Docker bounds; no log files in
		// the container's writable layer.
		"<level>warning</level>", "<console>1</console>", `<log remove="remove"/>`, `<errorlog remove="remove"/>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	// A restore test runs ClickHouse's own pool sizes (ruling T9d).
	for _, bad := range []string{"background_schedule_pool_size", "max_thread_pool_size"} {
		if strings.Contains(s, bad) {
			t.Errorf("%s is set in\n%s", bad, s)
		}
	}
	if _, err := RenderClickHouseConfig(0); err == nil {
		t.Error("zero memory accepted")
	}
}

func TestRenderClickHouseUsers(t *testing.T) {
	h := strings.Repeat("ab", 32)
	b, err := RenderClickHouseUsers(h)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"<olympos_admin>", "<password_sha256_hex>" + h + "</password_sha256_hex>",
		"<access_management>1</access_management>",
		// The image's default user has no password: it goes.
		`<default remove="remove"/>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Count(s, "<ip>::1</ip>") != 1 || strings.Count(s, "<ip>127.0.0.1</ip>") != 1 {
		t.Errorf("networks wrong:\n%s", s)
	}
	for _, bad := range []string{"", "xyz", "</x>" + h[4:], strings.ToUpper(h)} {
		if _, err := RenderClickHouseUsers(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRenderClickHouseIngest(t *testing.T) {
	b, err := RenderClickHouseIngest("/run/olympos-secrets/ingest-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"<openSSL>", "<client>",
		"<caConfig>/run/olympos-secrets/ingest-ca.pem</caConfig>",
		"<loadDefaultCAFile>false</loadDefaultCAFile>",
		"<verificationMode>strict</verificationMode>",
		"<name>RejectCertificateHandler</name>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	for _, bad := range []string{"", "relative/ca.pem", "/a/<b>.pem"} {
		if _, err := RenderClickHouseIngest(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
