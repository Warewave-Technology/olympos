package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfigDefaultsAndUnknownKey(t *testing.T) {
	dir := t.TempDir()

	// No file: the defaults.
	c, err := LoadConfig(filepath.Join(dir, "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.CAFile != "/etc/olympos-runner/ca.crt" || c.DataDir != "/var/lib/olympos-runner/runs" ||
		c.IdentityDir != "/var/lib/olympos-runner/identity" || c.DockerSocket != "/var/run/docker.sock" ||
		c.Share != 0.75 || c.RootfsBytes != 2147483648 || c.Ingest != nil || c.Server != "" {
		t.Fatalf("defaults: %+v", c)
	}

	// Keys set, the rest default.
	p := filepath.Join(dir, "runner.yaml")
	writeFile(t, p, "server: gw.example.com:8443\nserverName: gw.internal\n"+
		"limits:\n  share: 0.5\n  rootfsBytes: 1073741824\ningest:\n  host: ingest.example.com\n  port: 9443\n")
	c, err = LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "gw.example.com:8443" || c.ServerName != "gw.internal" ||
		c.Share != 0.5 || c.RootfsBytes != 1<<30 || c.Ingest == nil || c.Ingest.Host != "ingest.example.com" || c.Ingest.Port != 9443 ||
		c.DockerSocket != DefaultDockerSocket {
		t.Fatalf("config: %+v", c)
	}
	if got := (Config{Server: "gw.example.com:8443"}).serverName(); got != "gw.example.com" {
		t.Fatalf("serverName = %q", got)
	}

	// Unknown keys are an error, nested ones too.
	for _, body := range []string{"servr: x\n", "registryMirror: mirror.example.com\n", "limits:\n  share: 0.5\n  cpus: 2\n", "ingest:\n  hostt: x\n"} {
		writeFile(t, p, body)
		if _, err := LoadConfig(p); err == nil {
			t.Fatalf("%q: unknown key accepted", body)
		}
	}
	// Invalid values.
	for _, body := range []string{"limits:\n  share: 0\n", "limits:\n  share: 1.5\n", "limits:\n  rootfsBytes: 0\n", "limits:\n  rootfsBytes: -1\n",
		"ingest:\n  host: x\n", "ingest:\n  port: 9\n"} {
		writeFile(t, p, body)
		if _, err := LoadConfig(p); err == nil {
			t.Fatalf("%q: accepted", body)
		}
	}
	// An empty file is the defaults.
	writeFile(t, p, "")
	if _, err := LoadConfig(p); err != nil {
		t.Fatal(err)
	}
}

func TestSaveServer(t *testing.T) {
	p := filepath.Join(t.TempDir(), "etc", "runner.yaml")
	if err := SaveServer(p, "gw.example.com:8443"); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil || c.Server != "gw.example.com:8443" {
		t.Fatalf("%+v %v", c, err)
	}
	// A file with a server is left alone.
	if err := SaveServer(p, "other:1"); err != nil {
		t.Fatal(err)
	}
	if c, _ = LoadConfig(p); c.Server != "gw.example.com:8443" {
		t.Fatalf("server replaced: %q", c.Server)
	}
	// A file without one keeps its keys and comments.
	writeFile(t, p, "# my runner\nlimits:\n  share: 0.5")
	if err := SaveServer(p, "gw.example.com:8443"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	c, err = LoadConfig(p)
	if err != nil || c.Server != "gw.example.com:8443" || c.Share != 0.5 || !strings.Contains(string(b), "# my runner") {
		t.Fatalf("%q %+v %v", b, c, err)
	}
}

func TestSaveServerKeepsMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "runner.yaml")
	if err := os.WriteFile(p, []byte("# c\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := SaveServer(p, "gw.test:8443"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640", fi.Mode().Perm())
	}
	q := filepath.Join(t.TempDir(), "new.yaml")
	if err := SaveServer(q, "gw.test:8443"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(q); fi.Mode().Perm() != 0o640 {
		t.Fatalf("new file mode = %v, want 0640", fi.Mode().Perm())
	}
}
