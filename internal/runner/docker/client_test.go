package docker

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type rec struct {
	Method, Path, Query string
	Body                string
}

func fake(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*Client, *[]rec) {
	t.Helper()
	var mu sync.Mutex
	var recs []rec
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		recs = append(recs, rec{r.Method, r.URL.Path, r.URL.RawQuery, string(b)})
		mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		h(w, r)
	}))
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return New(sock), &recs
}

func TestPullRequiresDigest(t *testing.T) {
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {})
	if err := c.Pull(context.Background(), "postgres:16"); err == nil {
		t.Fatal("tag accepted")
	}
	if len(*recs) != 0 {
		t.Fatalf("HTTP call made: %v", *recs)
	}
}

func TestClientAgainstFakeDaemon(t *testing.T) {
	ctx := context.Background()
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/info"):
			io.WriteString(w, `{"ServerVersion":"29.1.3","MemTotal":8000,"NCPU":4,"SecurityOptions":["name=seccomp,profile=builtin","name=userns"],"DriverStatus":[["Backing Filesystem","xfs"],["Supports d_type","true"]]}`)
		case strings.HasSuffix(r.URL.Path, "/images/create"):
			io.WriteString(w, `{"status":"Pulling"}`+"\n"+`{"error":"denied","errorDetail":{"message":"denied"}}`+"\n")
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			w.WriteHeader(201)
			io.WriteString(w, `{"Id":"abc123"}`)
		case strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(204)
		case strings.HasSuffix(r.URL.Path, "/json") && strings.Contains(r.URL.Path, "/containers/abc123"):
			io.WriteString(w, `{"State":{"Running":false,"ExitCode":137,"OOMKilled":true}}`)
		case r.URL.Path == "/v1.44/containers/json":
			io.WriteString(w, `[{"Id":"abc123","Names":["/olympos-db-run-1"],"Labels":{"olympos.run":"run-1"}}]`)
		case r.Method == "DELETE":
			w.WriteHeader(204)
		case strings.HasSuffix(r.URL.Path, "/volumes/create"):
			w.WriteHeader(201)
			io.WriteString(w, `{}`)
		default:
			w.WriteHeader(500)
			io.WriteString(w, `{"message":"boom"}`)
		}
	})

	info, err := c.Info(ctx)
	if err != nil || info.ServerVersion != "29.1.3" || !info.UsernsRemap || info.MemTotal != 8000 || info.NCPU != 4 || info.BackingFS != "xfs" {
		t.Fatalf("info %+v %v", info, err)
	}
	if err := c.Pull(ctx, testImage); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("pull error %v", err)
	}
	if err := c.VolumeCreate(ctx, "olympos-test-run-1", 5<<30, map[string]string{"olympos.run": "run-1"}); err != nil {
		t.Fatal(err)
	}
	s, _ := DatabaseSpec(req("postgres"), paths())
	id, err := c.Create(ctx, "olympos-db-run-1", s)
	if err != nil || id != "abc123" {
		t.Fatalf("create %q %v", id, err)
	}
	if err := c.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	st, err := c.Inspect(ctx, id)
	if err != nil || st.Running || st.ExitCode != 137 || !st.OOMKilled {
		t.Fatalf("inspect %+v %v", st, err)
	}
	if err := c.Remove(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := c.VolumeRemove(ctx, "olympos-test-run-1"); err != nil {
		t.Fatal(err)
	}
	l, err := c.ListByLabel(ctx, "olympos.run")
	if err != nil || len(l) != 1 || l[0].ID != "abc123" || l[0].Name != "olympos-db-run-1" || l[0].Labels["olympos.run"] != "run-1" {
		t.Fatalf("list %+v %v", l, err)
	}
	rs, err := RelaySpec(req("clickhouse"), paths(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Create(ctx, "olympos-relay-run-1", rs); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(ctx, "x"); err != nil {
		t.Logf("start on 204 default ok")
	}

	got := *recs
	find := func(method, suffix string) rec {
		for _, r := range got {
			if r.Method == method && strings.HasSuffix(r.Path, suffix) {
				return r
			}
		}
		t.Fatalf("no %s %s in %v", method, suffix, got)
		return rec{}
	}
	for _, r := range got {
		if !strings.HasPrefix(r.Path, "/v1.44/") {
			t.Errorf("unversioned path %s", r.Path)
		}
	}
	if r := find("POST", "/images/create"); !strings.Contains(r.Query, "fromImage=postgres%40sha256") && !strings.Contains(r.Query, "fromImage=postgres@sha256") {
		t.Errorf("pull query %s", r.Query)
	}
	var vol map[string]any
	json.Unmarshal([]byte(find("POST", "/volumes/create").Body), &vol)
	if vol["Name"] != "olympos-test-run-1" || vol["Driver"] != "local" || vol["DriverOpts"].(map[string]any)["size"] != "5368709120" ||
		vol["Labels"].(map[string]any)["olympos.run"] != "run-1" {
		t.Errorf("volume body %v", vol)
	}
	cr := find("POST", "/containers/create")
	if !strings.Contains(cr.Query, "name=olympos-db-run-1") {
		t.Errorf("create query %s", cr.Query)
	}
	var body struct {
		Image      string
		Labels     map[string]string
		HostConfig struct {
			NetworkMode string
			CapDrop     []string
			CapAdd      []string
			SecurityOpt []string
			PidsLimit   int64
			Memory      int64
			NanoCpus    int64
			Tmpfs       map[string]string
			StorageOpt  map[string]string
			LogConfig   struct {
				Type   string
				Config map[string]string
			}
			Mounts []struct {
				Type, Source, Target string
				ReadOnly             bool
			}
		}
	}
	if err := json.Unmarshal([]byte(cr.Body), &body); err != nil {
		t.Fatal(err)
	}
	hc := body.HostConfig
	if body.Image != testImage || hc.NetworkMode != "none" || hc.PidsLimit != 512 || hc.Memory != 1<<30 || hc.NanoCpus != 2e9 ||
		hc.Tmpfs["/tmp"] != "rw,noexec,nosuid,size=256m" || len(hc.Mounts) != 2 || !hc.Mounts[1].ReadOnly || body.Labels["olympos.run"] != "run-1" ||
		hc.StorageOpt["size"] != "2147483648" || hc.LogConfig.Type != "local" || hc.LogConfig.Config["max-size"] != "10m" ||
		hc.LogConfig.Config["max-file"] != "3" {
		t.Errorf("create body %s", cr.Body)
	}
	var relayCreate struct {
		Cmd  []string
		User string
	}
	n := 0
	for _, r := range got {
		if r.Method == "POST" && strings.HasSuffix(r.Path, "/containers/create") {
			if n++; n == 2 {
				json.Unmarshal([]byte(r.Body), &relayCreate)
			}
		}
	}
	if strings.Join(relayCreate.Cmd, " ") != "--socket-dir /run/olympos --db-port 9000 --ingest-port 5432" || relayCreate.User != "0:0" {
		t.Errorf("relay create body: %+v", relayCreate)
	}
	find("POST", "/containers/abc123/start")
	rm := find("DELETE", "/containers/abc123")
	if !strings.Contains(rm.Query, "force=true") || !strings.Contains(rm.Query, "v=true") {
		t.Errorf("remove query %s", rm.Query)
	}
	find("DELETE", "/volumes/olympos-test-run-1")
	ls := find("GET", "/containers/json")
	if !strings.Contains(ls.Query, "all=true") || !strings.Contains(ls.Query, "filters=%7B%22label%22%3A%5B%22olympos.run%22%5D%7D") {
		t.Errorf("list query %s", ls.Query)
	}
}

func TestClientErrorMessage(t *testing.T) {
	c, _ := fake(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		io.WriteString(w, `{"message":"name in use"}`)
	})
	_, err := c.Create(context.Background(), "n", ContainerSpec{})
	if err == nil || !strings.Contains(err.Error(), "name in use") {
		t.Fatalf("%v", err)
	}
}

func TestClientExtras(t *testing.T) {
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/info"):
			io.WriteString(w, `{"ServerVersion":"29.1.3","DockerRootDir":"/var/lib/docker/100000.100000","SecurityOptions":["name=userns"]}`)
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			w.WriteHeader(201)
			io.WriteString(w, `{"Id":"abc123"}`)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{"message":"No such container: x"}`)
		}
	})
	ctx := context.Background()
	info, err := c.Info(ctx)
	if err != nil || info.RootDir != "/var/lib/docker/100000.100000" {
		t.Fatalf("info %+v %v", info, err)
	}
	if _, err := c.Create(ctx, "n", ContainerSpec{ExtraHosts: []string{"ingest.example.com:127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	var body struct{ HostConfig struct{ ExtraHosts []string } }
	json.Unmarshal([]byte((*recs)[1].Body), &body)
	if len(body.HostConfig.ExtraHosts) != 1 || body.HostConfig.ExtraHosts[0] != "ingest.example.com:127.0.0.1" {
		t.Errorf("create body %s", (*recs)[1].Body)
	}
	_, err = c.Inspect(ctx, "x")
	if !IsNotFound(err) {
		t.Errorf("IsNotFound(%v) = false", err)
	}
	if IsNotFound(nil) {
		t.Error("IsNotFound(nil)")
	}
}

func TestListVolumesByLabel(t *testing.T) {
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"Volumes":[{"Name":"olympos-test-run-1","Labels":{"olympos.run":"run-1"}},{"Name":"x","Labels":null}],"Warnings":null}`)
	})
	vs, err := c.ListVolumesByLabel(context.Background(), "olympos.run")
	if err != nil || len(vs) != 2 || vs[0].Name != "olympos-test-run-1" || vs[0].Labels["olympos.run"] != "run-1" || vs[1].Name != "x" {
		t.Fatalf("volumes %+v %v", vs, err)
	}
	r := (*recs)[0]
	if r.Method != "GET" || r.Path != "/v1.44/volumes" || r.Query != "filters=%7B%22label%22%3A%5B%22olympos.run%22%5D%7D" {
		t.Fatalf("request %+v", r)
	}
}

func TestImageExists(t *testing.T) {
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/images/postgres@sha256:") {
			io.WriteString(w, `{"Id":"sha256:abc"}`)
			return
		}
		w.WriteHeader(404)
		io.WriteString(w, `{"message":"No such image"}`)
	})
	ctx := context.Background()
	if ok, err := c.ImageExists(ctx, testImage); err != nil || !ok {
		t.Fatalf("local image: %v %v", ok, err)
	}
	if ok, err := c.ImageExists(ctx, "registry.example.com/pg16@sha256:"+strings.Repeat("ab", 32)); err != nil || ok {
		t.Fatalf("missing image: %v %v", ok, err)
	}
	if r := (*recs)[1]; r.Method != "GET" || r.Path != "/v1.44/images/registry.example.com/pg16@sha256:"+strings.Repeat("ab", 32)+"/json" {
		t.Fatalf("request %+v", r)
	}
	for _, bad := range []string{"../containers/x", "a b", "x?y"} {
		if _, err := c.ImageExists(ctx, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if len(*recs) != 2 {
		t.Errorf("requests %v", *recs)
	}
}

// Every container the runner makes goes through Create, which gives it a
// core limit of 0: a server that crashes writes no memory (restored rows,
// its password) to the VM's disk, whatever the spec says.
func TestEveryContainerHasNoCoreDumps(t *testing.T) {
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"Id":"abc123"}`)
	})
	ctx := context.Background()
	db, err := DatabaseSpec(req("postgresql"), paths())
	if err != nil {
		t.Fatal(err)
	}
	ch, err := DatabaseSpec(req("clickhouse"), paths())
	if err != nil {
		t.Fatal(err)
	}
	relay, err := RelaySpec(req("postgresql"), paths(), "abc123")
	if err != nil {
		t.Fatal(err)
	}
	// The quota self-test and the disk check are bare specs.
	probe := ContainerSpec{Image: testImage, Entrypoint: []string{"/bin/sh", "-c", "true"}, NetworkMode: "none"}
	for _, s := range []ContainerSpec{db, ch, relay, probe, {}} {
		if _, err := c.Create(ctx, "n", s); err != nil {
			t.Fatal(err)
		}
	}
	if len(*recs) != 5 {
		t.Fatalf("requests %v", *recs)
	}
	for _, r := range *recs {
		var body struct {
			HostConfig struct {
				Ulimits []struct {
					Name       string
					Soft, Hard int64
				}
			}
		}
		if err := json.Unmarshal([]byte(r.Body), &body); err != nil {
			t.Fatal(err)
		}
		u := body.HostConfig.Ulimits
		if len(u) != 1 || u[0].Name != "core" || u[0].Soft != 0 || u[0].Hard != 0 || !strings.Contains(r.Body, `"Ulimits":[{"Hard":0,"Name":"core","Soft":0}]`) {
			t.Errorf("ulimits %+v in %s", u, r.Body)
		}
	}
}

// ImageVolumes reads the volumes an image declares (its VOLUME lines).
func TestImageVolumes(t *testing.T) {
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/images/postgres@sha256:"):
			_, _ = io.WriteString(w, `{"Id":"sha256:abc","Config":{"Volumes":{"/var/lib/postgresql":{},"/b":{}}}}`)
		case strings.Contains(r.URL.Path, "/images/clickhouse@sha256:"):
			_, _ = io.WriteString(w, `{"Id":"sha256:abc","Config":{"Volumes":null}}`)
		default:
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"message":"No such image"}`)
		}
	})
	ctx := context.Background()
	vols, err := c.ImageVolumes(ctx, testImage)
	if err != nil || !reflect.DeepEqual(vols, []string{"/b", "/var/lib/postgresql"}) {
		t.Fatalf("volumes %v %v", vols, err)
	}
	if r := (*recs)[0]; r.Method != "GET" || r.Path != "/v1.44/images/"+testImage+"/json" {
		t.Fatalf("request %+v", r)
	}
	if vols, err := c.ImageVolumes(ctx, "clickhouse@sha256:"+strings.Repeat("ab", 32)); err != nil || len(vols) != 0 {
		t.Fatalf("no volumes: %v %v", vols, err)
	}
	if _, err := c.ImageVolumes(ctx, "other@sha256:"+strings.Repeat("ab", 32)); err == nil {
		t.Error("a missing image has volumes")
	}
	if _, err := c.ImageVolumes(ctx, "../containers/x"); err == nil || len(*recs) != 3 {
		t.Errorf("a path accepted: %v %v", err, *recs)
	}
}

// VolumeExists asks the daemon for the volume by name; a 404 is no volume.
func TestVolumeExists(t *testing.T) {
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.44/volumes/olympos-test-a" {
			_, _ = io.WriteString(w, `{"Name":"olympos-test-a"}`)
			return
		}
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"message":"get olympos-test-b: no such volume"}`)
	})
	ctx := context.Background()
	if ok, err := c.VolumeExists(ctx, "olympos-test-a"); err != nil || !ok {
		t.Fatalf("existing volume: %v %v", ok, err)
	}
	if ok, err := c.VolumeExists(ctx, "olympos-test-b"); err != nil || ok {
		t.Fatalf("missing volume: %v %v", ok, err)
	}
	if _, err := c.VolumeExists(ctx, ""); err == nil || len(*recs) != 2 {
		t.Fatalf("empty name: %v %v", err, *recs)
	}
	if r := (*recs)[0]; r.Method != "GET" {
		t.Fatalf("request %+v", r)
	}
}

// ContainerMounts reads what a container mounts, as Docker made it: a
// volume by its name (an anonymous one included), a bind by its host path.
func TestContainerMounts(t *testing.T) {
	c, recs := fake(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"State":{"Running":false},"Mounts":[`+
			`{"Type":"volume","Name":"olympos-test-run-1-0123456789abcdef","Source":"/var/lib/docker/volumes/x/_data","Destination":"/var/lib/postgresql/data","RW":true},`+
			`{"Type":"volume","Name":"84e04241e18d","Source":"/var/lib/docker/volumes/84e04241e18d/_data","Destination":"/var/lib/postgresql/data/sub","RW":true},`+
			`{"Type":"bind","Source":"/var/lib/olympos-runner/runs/run-1/secrets","Destination":"/run/olympos-secrets","RW":false}]}`)
	})
	got, err := c.ContainerMounts(context.Background(), "abc123")
	want := []Mount{
		{Type: "volume", Source: "olympos-test-run-1-0123456789abcdef", Target: "/var/lib/postgresql/data"},
		{Type: "volume", Source: "84e04241e18d", Target: "/var/lib/postgresql/data/sub"},
		{Type: "bind", Source: "/var/lib/olympos-runner/runs/run-1/secrets", Target: "/run/olympos-secrets", ReadOnly: true},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("mounts %+v %v", got, err)
	}
	if r := (*recs)[0]; r.Method != "GET" || r.Path != "/v1.44/containers/abc123/json" {
		t.Fatalf("request %+v", r)
	}
}
