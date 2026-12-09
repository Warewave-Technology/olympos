package docker

import (
	"reflect"
	"strings"
	"testing"
)

const testImage = "postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"

func req(engine string) StartRequest {
	return StartRequest{RunID: "run-1", RunnerID: "runner-1", Engine: engine, Image: testImage,
		MemoryBytes: 1 << 30, NanoCPUs: 2e9, DiskBytes: 5 << 30, RootfsBytes: 2 << 30, IngestPort: 5432}
}

var wantLogs = &LogConfig{Type: "local", Config: map[string]string{"max-size": "10m", "max-file": "3"}}

func paths() RunPaths {
	return RunPaths{Dir: "/var/lib/olympos-runner/runs/run-1", SecretsDir: "/var/lib/olympos-runner/runs/run-1/secrets",
		SocketDir: "/var/lib/olympos-runner/runs/run-1/sock", RelayBinary: "/usr/bin/olympos-relay"}
}

func TestDatabaseSpecIsolation(t *testing.T) {
	for _, engine := range []string{"postgres", "clickhouse"} {
		t.Run(engine, func(t *testing.T) {
			s, err := DatabaseSpec(req(engine), paths())
			if err != nil {
				t.Fatal(err)
			}
			if s.NetworkMode != "none" {
				t.Errorf("network %q", s.NetworkMode)
			}
			if !reflect.DeepEqual(s.CapDrop, []string{"ALL"}) ||
				!reflect.DeepEqual(s.CapAdd, []string{"CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER"}) {
				t.Errorf("caps %v %v", s.CapDrop, s.CapAdd)
			}
			if !reflect.DeepEqual(s.SecurityOpt, []string{"no-new-privileges"}) {
				t.Errorf("secopt %v", s.SecurityOpt)
			}
			// ClickHouse starts about 700 threads with its default pools
			// (ruling T9d); PostgreSQL stays at 512.
			wantPids := int64(512)
			if engine == "clickhouse" {
				wantPids = 4096
			}
			if s.PidsLimit != wantPids || s.Memory != 1<<30 || s.NanoCPUs != 2e9 {
				t.Errorf("limits %d %d %d", s.PidsLimit, s.Memory, s.NanoCPUs)
			}
			if s.Tmpfs["/tmp"] != "rw,noexec,nosuid,size=256m" {
				t.Errorf("tmpfs %v", s.Tmpfs)
			}
			// The disk bound covers the writable layer and the logs, not
			// only the volume.
			if !reflect.DeepEqual(s.StorageOpt, map[string]string{"size": "2147483648"}) {
				t.Errorf("storage opt %v", s.StorageOpt)
			}
			if !reflect.DeepEqual(s.LogConfig, wantLogs) {
				t.Errorf("log config %+v", s.LogConfig)
			}
			if s.Labels["olympos.run"] != "run-1" || s.Labels["olympos.runner"] != "runner-1" || len(s.Labels) != 2 {
				t.Errorf("labels %v", s.Labels)
			}
			want := []Mount{{Type: "volume", Source: "olympos-test-run-1"}, {Type: "bind", Source: paths().SecretsDir, Target: "/run/olympos-secrets", ReadOnly: true}}
			if engine == "postgres" {
				want[0].Target = "/var/lib/postgresql/data"
			} else {
				want[0].Target = "/var/lib/clickhouse"
				want = append(want,
					Mount{Type: "bind", Source: paths().Dir + "/config.d", Target: "/etc/clickhouse-server/config.d", ReadOnly: true},
					Mount{Type: "bind", Source: paths().Dir + "/users.d", Target: "/etc/clickhouse-server/users.d", ReadOnly: true})
			}
			if !reflect.DeepEqual(s.Mounts, want) {
				t.Errorf("mounts\n got %+v\nwant %+v", s.Mounts, want)
			}
			for _, m := range s.Mounts {
				if strings.Contains(m.Source, "docker.sock") {
					t.Error("docker socket mounted")
				}
			}
			if engine == "postgres" {
				env := strings.Join(s.Env, "\n")
				// No trust lines in pg_hba.conf: the relay connects from
				// 127.0.0.1, which the image's initdb would trust.
				for _, w := range []string{"POSTGRES_PASSWORD_FILE=/run/olympos-secrets/password", "POSTGRES_USER=olympos_admin",
					"POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=scram-sha-256", "POSTGRES_HOST_AUTH_METHOD=scram-sha-256"} {
					if !strings.Contains(env, w) {
						t.Errorf("env lacks %s", w)
					}
				}
				if strings.Contains(env, "POSTGRES_PASSWORD=") {
					t.Error("plain password env")
				}
			}
		})
	}
}

func TestDatabaseSpecRejects(t *testing.T) {
	r := req("postgres")
	r.RunID = ""
	if _, err := DatabaseSpec(r, paths()); err == nil {
		t.Error("empty run id accepted")
	}
	r = req("mysql")
	if _, err := DatabaseSpec(r, paths()); err == nil {
		t.Error("unknown engine accepted")
	}
	r = req("postgres")
	r.Image = "postgres:16"
	if _, err := DatabaseSpec(r, paths()); err == nil {
		t.Error("tag image accepted")
	}
	r = req("postgres")
	r.RootfsBytes = 0
	if _, err := DatabaseSpec(r, paths()); err == nil {
		t.Error("an unbounded writable layer accepted")
	}
}

func TestRelaySpec(t *testing.T) {
	s, err := RelaySpec(req("postgres"), paths(), "dbid")
	if err != nil {
		t.Fatal(err)
	}
	if s.NetworkMode != "container:dbid" || !reflect.DeepEqual(s.Entrypoint, []string{"/olympos-relay"}) || s.User != "0:0" {
		t.Errorf("%q %v %q", s.NetworkMode, s.Entrypoint, s.User)
	}
	if !reflect.DeepEqual(s.CapDrop, []string{"ALL"}) || !reflect.DeepEqual(s.SecurityOpt, []string{"no-new-privileges"}) || len(s.CapAdd) != 0 {
		t.Errorf("caps %v %v %v", s.CapDrop, s.CapAdd, s.SecurityOpt)
	}
	want := []Mount{
		{Type: "bind", Source: "/usr/bin/olympos-relay", Target: "/olympos-relay", ReadOnly: true},
		{Type: "bind", Source: paths().SocketDir, Target: "/run/olympos"},
	}
	if !reflect.DeepEqual(s.Mounts, want) {
		t.Errorf("mounts %+v", s.Mounts)
	}
	if s.Image != testImage || s.Labels["olympos.run"] != "run-1" {
		t.Errorf("image/labels %v", s.Labels)
	}
	// Read-only root: no StorageOpt needed, but its logs are bounded.
	if !reflect.DeepEqual(s.LogConfig, wantLogs) || s.StorageOpt != nil {
		t.Errorf("log config %+v, storage opt %v", s.LogConfig, s.StorageOpt)
	}
	for _, tc := range []struct {
		engine string
		ingest int
		want   []string
	}{
		{"postgresql", 0, []string{"--socket-dir", "/run/olympos", "--db-port", "5432"}},
		{"clickhouse", 0, []string{"--socket-dir", "/run/olympos", "--db-port", "9000"}},
		{"postgres", 9444, []string{"--socket-dir", "/run/olympos", "--db-port", "5432", "--ingest-port", "9444"}},
		{"clickhouse", 9444, []string{"--socket-dir", "/run/olympos", "--db-port", "9000", "--ingest-port", "9444"}},
	} {
		r := req(tc.engine)
		r.IngestPort = tc.ingest
		s, err := RelaySpec(r, paths(), "dbid")
		if err != nil || !reflect.DeepEqual(s.Cmd, tc.want) {
			t.Errorf("%s/%d: %v %v", tc.engine, tc.ingest, s.Cmd, err)
		}
		if len(s.Env) != 0 {
			t.Errorf("env %v", s.Env)
		}
	}
	if _, err := RelaySpec(req("postgres"), paths(), ""); err == nil {
		t.Error("empty dbID accepted")
	}
	if _, err := RelaySpec(req("mysql"), paths(), "dbid"); err == nil {
		t.Error("unknown engine accepted")
	}
}

func TestDatabaseSpecIngestHost(t *testing.T) {
	r := req("clickhouse")
	r.IngestHost, r.IngestPort = "ingest.example.com", 9444
	s, err := DatabaseSpec(r, paths())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.ExtraHosts, []string{"ingest.example.com:127.0.0.1"}) {
		t.Errorf("extra hosts %v", s.ExtraHosts)
	}
	// Only a native ClickHouse run (host and port) maps the ingest host.
	for _, r := range []StartRequest{req("clickhouse"), req("postgresql")} {
		r.IngestPort = 0
		if r.Engine == "postgresql" {
			r.IngestHost, r.IngestPort = "ingest.example.com", 9444
		}
		s, err := DatabaseSpec(r, paths())
		if err != nil || len(s.ExtraHosts) != 0 {
			t.Errorf("%s: extra hosts %v %v", r.Engine, s.ExtraHosts, err)
		}
	}
}
