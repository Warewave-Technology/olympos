package dashboards_test

// Golden tests of the built-in dashboards (SPEC §23.5, task rule 5): every
// panel of every dashboard is read through the real path, the guard, the
// reader's cache and isolation, the agent's own Prometheus handler and
// HTTP/2 server, and the decoder, against Prometheus answers recorded from
// a kind cluster running kube-prometheus-stack (testdata/kps-96/README.md).
// Its output is compared with testdata/kps-96/golden/<dashboard>.json; a
// second pass answers every query with no series and expects each panel's
// "No data" with its metric names (golden/<dashboard>.nodata.json).
//
// Record one directory again (a Prometheus at METRICS_RECORD, port-forwarded;
// its README has the setup):
//
//	METRICS_RECORD=http://127.0.0.1:19090 METRICS_RECORD_DIR=kps-96 go test ./internal/dashboards -run TestGolden -update
//
// Update the goldens from the recorded answers:
//
//	go test ./internal/dashboards -run TestGolden -update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/agent"
	"github.com/Warewave-Technology/olympos/internal/dashboards"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	"github.com/Warewave-Technology/olympos/internal/promread"
)

var update = flag.Bool("update", false, "rewrite the golden files (and, with METRICS_RECORD, the recorded answers)")

// recordings are the directories of testdata, each one recording with its
// meta.json.
var recordings = []string{"testdata/kps-96", "testdata/components-2612", "testdata/traefik-43", "testdata/traefik-43-podmonitor"}

// golden is one dashboard read with one set of variables.
type golden struct {
	// Name of the golden files (golden/<name>.json).
	Name      string            `json:"name"`
	Dashboard string            `json:"dashboard"`
	Variables dashboards.Values `json:"variables"`
	// Shaped names the handler that answers instead of recorded answers
	// (README): volumes, olympos.
	Shaped string `json:"shaped,omitempty"`
}

// meta is what a recording was made with.
type meta struct {
	Now     time.Time `json:"now"`
	Cluster uuid.UUID `json:"cluster"`
	Goldens []golden  `json:"goldens"`
}

// answerKey names a recorded answer: the request's path and its sorted form.
func answerKey(path string, form url.Values) string {
	h := sha256.Sum256([]byte(path + "?" + form.Encode()))
	return hex.EncodeToString(h[:8])
}

// fakeProm answers from recorded files, records through to a live
// Prometheus, or answers every query with no series (empty).
type fakeProm struct {
	t      testing.TB
	dir    string
	record string
	empty  bool
}

func (f *fakeProm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	form := r.Form
	key := answerKey(r.URL.Path, form)
	w.Header().Set("Content-Type", "application/json")
	if f.empty {
		_, _ = w.Write(emptyAnswer(r.URL.Path, form))
		return
	}
	file := filepath.Join(f.dir, key+".json")
	if _, err := os.Stat(file); f.record != "" && os.Getenv("METRICS_RECORD_MISSING") == "1" && err == nil {
		f.record = "" // keep what was recorded; ask only for answers missing
		defer func() { f.record = os.Getenv("METRICS_RECORD") }()
	}
	if f.record != "" {
		resp, err := http.PostForm(f.record+r.URL.Path, form)
		if err != nil {
			f.t.Errorf("record %s: %v", r.URL.Path, err)
			w.WriteHeader(502)
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var pretty bytes.Buffer
		if json.Indent(&pretty, b, "", " ") == nil {
			b = pretty.Bytes()
		}
		b = append(b, '\n')
		if err := os.WriteFile(file, b, 0o644); err != nil {
			f.t.Error(err)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(b)
		return
	}
	b, err := os.ReadFile(file)
	if err != nil {
		f.t.Errorf("no recorded answer for %s?%s (%s)", r.URL.Path, form.Encode(), key)
		w.WriteHeader(500)
		return
	}
	_, _ = w.Write(b)
}

// emptyAnswer is Prometheus's answer with no series.
func emptyAnswer(path string, form url.Values) []byte {
	switch {
	case strings.HasSuffix(path, "/query_range"):
		return []byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`)
	case strings.HasSuffix(path, "/query"):
		return []byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`)
	case strings.HasSuffix(path, "/alerts"):
		return []byte(`{"status":"success","data":{"alerts":[]}}`)
	}
	return []byte(`{"status":"success","data":[]}`)
}

type pipeConn struct{ net.Conn }

func (pipeConn) WireBytes() int64 { return 0 }

// tunnelDialer serves every tunnel with the agent's handler and HTTP/2
// server in front of prom.
type tunnelDialer struct{ addr string }

func (d tunnelDialer) DialPrometheus(context.Context, uuid.UUID, string, int64) (gateway.Conn, error) {
	a, b := net.Pipe()
	h := agent.PrometheusHandler(func() (agent.PromTarget, error) { return agent.PromTarget{Addr: d.addr}, nil },
		&http.Client{Transport: &http.Transport{Proxy: nil}}, agent.DefaultPrometheusBody)
	go func() {
		defer a.Close()
		agent.ServePrometheusTunnel(context.Background(), a, h)
	}()
	return pipeConn{b}, nil
}

func newReader(t *testing.T, prom http.Handler, now time.Time) *promread.Reader {
	srv := httptest.NewServer(prom)
	t.Cleanup(srv.Close)
	r := &promread.Reader{Dialer: tunnelDialer{addr: strings.TrimPrefix(srv.URL, "http://")}, Limits: promread.DefaultLimits(),
		Now: func() time.Time { return now },
		Using: func(context.Context, uuid.UUID) (promread.Instance, string, error) {
			return promread.Instance{InstanceID: strings.Repeat("a", 32)}, "", nil
		}}
	return r
}

func readMeta(t *testing.T, dir string) meta {
	var m meta
	b, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// panelsOf reads every panel of a dashboard over the 6 hours before now.
func panelsOf(t *testing.T, r *promread.Reader, m meta, g golden, d *dashboards.Dashboard) map[string]any {
	vals, err := dashboards.CheckValues(d, g.Variables)
	if err != nil {
		t.Fatalf("%s: %v", d.ID, err)
	}
	out := map[string]any{}
	for i := range d.Panels {
		p := &d.Panels[i]
		data, err := dashboards.RunPanel(context.Background(), r, dashboards.PanelRequest{Dashboard: d, Panel: p, Cluster: m.Cluster,
			Principal: "test", From: m.Now.Add(-6 * time.Hour), To: m.Now, Values: vals})
		if err != nil {
			out[p.ID] = map[string]string{"error": err.Error()}
			continue
		}
		data.Cached = false
		out[p.ID] = data
	}
	return out
}

func compareGolden(t *testing.T, file string, got any) {
	b, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *update {
		if err := os.WriteFile(file, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(b, want) {
		t.Errorf("%s differs from the golden; run with -update to see the change in git diff", file)
	}
}

func TestGolden(t *testing.T) {
	set, err := dashboards.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	record := os.Getenv("METRICS_RECORD")
	only := os.Getenv("METRICS_RECORD_DIR") // record one recording only
	if record != "" && !*update {
		t.Fatal("METRICS_RECORD needs -update")
	}
	covered := map[string]bool{}
	for _, dir := range recordings {
		m := readMeta(t, dir)
		rec := record
		if only != "" && filepath.Base(dir) != only {
			rec = ""
		}
		if rec != "" && os.Getenv("METRICS_RECORD_MISSING") != "1" {
			m.Now = time.Now().UTC().Truncate(time.Minute)
			b, _ := json.MarshalIndent(m, "", " ")
			_ = os.WriteFile(filepath.Join(dir, "meta.json"), append(b, '\n'), 0o644)
			// The firing alerts, for Metrics home's mock and the alerts golden.
			if resp, err := http.Get(rec + "/api/v1/alerts"); err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				var pretty bytes.Buffer
				if json.Indent(&pretty, b, "", " ") == nil {
					_ = os.WriteFile(filepath.Join(dir, "alerts.json"), append(pretty.Bytes(), '\n'), 0o644)
				}
			}
		}
		_ = os.MkdirAll(filepath.Join(dir, "answers"), 0o755)
		_ = os.MkdirAll(filepath.Join(dir, "golden"), 0o755)
		for _, g := range m.Goldens {
			d, ok := set.Get(g.Dashboard)
			if !ok {
				t.Fatalf("%s: unknown dashboard %s", dir, g.Dashboard)
			}
			covered[d.ID] = true
			t.Run(filepath.Base(dir)+"/"+g.Name, func(t *testing.T) {
				var prom http.Handler = &fakeProm{t: t, dir: filepath.Join(dir, "answers"), record: rec}
				switch g.Shaped {
				case "volumes":
					prom = shapedVolumes{}
				case "olympos":
					prom = shapedOlympos{}
				case "":
				default:
					t.Fatalf("unknown shaped handler %s", g.Shaped)
				}
				r := newReader(t, prom, m.Now)
				got := panelsOf(t, r, m, g, d)
				compareGolden(t, filepath.Join(dir, "golden", g.Name+".json"), got)
				// A recording with data: at least one panel has series,
				// and no panel failed.
				filled := false
				for id, v := range got {
					if e, ok := v.(map[string]string); ok {
						t.Errorf("panel %s: %s", id, e["error"])
						continue
					}
					filled = filled || v.(*dashboards.PanelData).Status == "ok"
				}
				if !filled {
					t.Errorf("no panel of %s has data in the recording", g.Name)
				}

				// Missing metrics: every panel says No data with its metric
				// names, in the normal style (status no_data, never an error).
				empty := panelsOf(t, newReader(t, &fakeProm{t: t, empty: true}, m.Now), m, g, d)
				for i := range d.Panels {
					p := &d.Panels[i]
					pd, ok := empty[p.ID].(*dashboards.PanelData)
					if !ok {
						t.Errorf("panel %s without metrics: %v", p.ID, empty[p.ID])
						continue
					}
					if p.Type == "text" {
						continue
					}
					if pd.Status != "no_data" || len(pd.Expects) == 0 || fmt.Sprint(pd.Expects) != fmt.Sprint(p.Expects) {
						t.Errorf("panel %s without metrics: status %s, expects %v", p.ID, pd.Status, pd.Expects)
					}
				}
				compareGolden(t, filepath.Join(dir, "golden", g.Name+".nodata.json"), empty)
			})
		}
	}
	// Every grid dashboard has goldens.
	for _, d := range set.All() {
		if d.Layout == "grid" && !covered[d.ID] {
			t.Errorf("dashboard %s has no golden", d.ID)
		}
	}
}

// shapedVolumes answers the Volumes dashboard's queries with kubelet's
// volume stats shaped by hand (testdata/kps-96/README.md): the kind
// cluster's local-path volumes report none. Three claims, the values of
// docs/design/metrics-dashboard-cluster.html.
type shapedVolumes struct{}

func (shapedVolumes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	q := r.Form.Get("query")
	claims := []struct {
		ns, pvc                 string
		used, cap, inodes, days float64
	}{
		{"data", "pg-main-1", 0.88, 100 << 30, 0.12, 4},
		{"monitoring", "prometheus-db-0", 0.71, 50 << 30, 0.05, 19},
		{"messaging", "js-nats-1", 0.62, 20 << 30, 0.31, 33},
	}
	value := func(c int) float64 {
		x := claims[c]
		switch {
		case strings.Contains(q, "inodes_used"):
			return x.inodes
		case strings.Contains(q, "deriv"):
			return x.days
		case strings.Contains(q, "used_bytes"):
			return x.used
		}
		return x.cap
	}
	w.Header().Set("Content-Type", "application/json")
	var b strings.Builder
	rangeQ := strings.HasSuffix(r.URL.Path, "/query_range")
	if rangeQ {
		b.WriteString(`{"status":"success","data":{"resultType":"matrix","result":[`)
	} else {
		b.WriteString(`{"status":"success","data":{"resultType":"vector","result":[`)
	}
	for i, c := range claims {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"metric":{"namespace":%q,"persistentvolumeclaim":%q},`, c.ns, c.pvc)
		if rangeQ {
			start, _ := dashboards.ParseTime(r.Form.Get("start"), time.Time{})
			end, _ := dashboards.ParseTime(r.Form.Get("end"), time.Time{})
			var step int64 = 60
			fmt.Sscan(r.Form.Get("step"), &step)
			b.WriteString(`"values":[`)
			for t := start.Unix(); t <= end.Unix(); t += step {
				if t != start.Unix() {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `[%d,"%g"]`, t, value(i))
			}
			b.WriteString(`]}`)
		} else {
			tm, _ := dashboards.ParseTime(r.Form.Get("time"), time.Time{})
			fmt.Fprintf(&b, `"value":[%d,"%g"]}`, tm.Unix(), value(i))
		}
	}
	b.WriteString(`]}}`)
	_, _ = w.Write([]byte(b.String()))
}

// TestWebFixtures writes the web UI's mock data (web/src/mocks/metricsFixtures.json, VITE_MOCK only) from the
// definitions and the goldens, so that the mock UI shows the recorded cluster: each series cut to at most 90
// points, and the recorded alerts. Without -update it checks the file is current.
func TestWebFixtures(t *testing.T) {
	set, err := dashboards.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	type fixtures struct {
		Dashboards []*dashboards.Dashboard                     `json:"dashboards"`
		Panels     map[string]map[string]*dashboards.PanelData `json:"panels"`
		Alerts     json.RawMessage                             `json:"alerts"`
	}
	out := fixtures{Panels: map[string]map[string]*dashboards.PanelData{}}
	files := map[string]string{} // dashboard → its golden named like it
	var alerts []json.RawMessage
	for _, dir := range recordings {
		m := readMeta(t, dir)
		for _, g := range m.Goldens {
			if g.Name == g.Dashboard {
				files[g.Dashboard] = filepath.Join(dir, "golden", g.Name+".json")
			}
		}
		if b, err := os.ReadFile(filepath.Join(dir, "alerts.json")); err == nil {
			var a struct {
				Data struct {
					Alerts []json.RawMessage `json:"alerts"`
				} `json:"data"`
			}
			if json.Unmarshal(b, &a) == nil {
				alerts = append(alerts, a.Data.Alerts...)
			}
		}
	}
	for _, d := range set.All() {
		out.Dashboards = append(out.Dashboards, d)
		b, err := os.ReadFile(files[d.ID])
		if err != nil {
			continue // a dashboard without goldens yet (later milestones)
		}
		var panels map[string]*dashboards.PanelData
		if err := json.Unmarshal(b, &panels); err != nil {
			t.Fatalf("%s: %v", d.ID, err)
		}
		for _, p := range panels {
			if p == nil {
				continue
			}
			for i := range p.Series {
				v := p.Series[i].Values
				if n := len(v); n > 90 {
					keep := make([]promread.Sample, 0, 90)
					for j := 0; j < 90; j++ {
						keep = append(keep, v[j*(n-1)/89])
					}
					p.Series[i].Values = keep
				}
			}
		}
		out.Panels[d.ID] = panels
	}
	if alerts == nil {
		alerts = []json.RawMessage{}
	}
	out.Alerts, _ = json.Marshal(map[string]any{"status": "success", "data": map[string]any{"alerts": alerts}})
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	compareGolden(t, filepath.Join("..", "..", "web", "src", "mocks", "metricsFixtures.json"), json.RawMessage(b))
}

// shapedOlympos answers the Olympos agent & probe dashboard's queries with
// the server's own metric names (internal/metrics), shaped by hand: no
// Olympos server was scraped in kind (testdata/components-2612/README.md).
type shapedOlympos struct{}

func (shapedOlympos) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	q := r.Form.Get("query")
	type series struct {
		labels string
		v      float64
	}
	var out []series
	switch {
	case strings.Contains(q, "by (cluster)"):
		out = []series{{`{"cluster":"5b0a7c1e-2f4d-4e8a-9c3b-7d1e6f2a8b40"}`, 2}, {`{"cluster":"c7e4f9a2-3b1d-4c6e-8a5f-0e9d2b7c4a13"}`, 1}}
	case strings.Contains(q, "by (result)"):
		out = []series{{`{"result":"passed"}`, 118}, {`{"result":"failed"}`, 2}, {`{"result":"error"}`, 0}}
	case strings.Contains(q, "olympos_probe_runs_total"):
		out = []series{{`{}`, 2}}
	case strings.Contains(q, "olympos_agent_reconnects_total"):
		out = []series{{`{}`, 3}}
	case strings.Contains(q, "olympos_tunnels_open"):
		out = []series{{`{}`, 14}}
	case strings.Contains(q, "olympos_agents_online"):
		out = []series{{`{}`, 9}}
	}
	w.Header().Set("Content-Type", "application/json")
	var b strings.Builder
	rangeQ := strings.HasSuffix(r.URL.Path, "/query_range")
	kind := "vector"
	if rangeQ {
		kind = "matrix"
	}
	fmt.Fprintf(&b, `{"status":"success","data":{"resultType":%q,"result":[`, kind)
	for i, x := range out {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"metric":%s,`, x.labels)
		if rangeQ {
			start, _ := dashboards.ParseTime(r.Form.Get("start"), time.Time{})
			end, _ := dashboards.ParseTime(r.Form.Get("end"), time.Time{})
			var step int64 = 60
			fmt.Sscan(r.Form.Get("step"), &step)
			b.WriteString(`"values":[`)
			for t := start.Unix(); t <= end.Unix(); t += step {
				if t != start.Unix() {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `[%d,"%g"]`, t, x.v)
			}
			b.WriteString(`]}`)
		} else {
			tm, _ := dashboards.ParseTime(r.Form.Get("time"), time.Time{})
			fmt.Fprintf(&b, `"value":[%d,"%g"]}`, tm.Unix(), x.v)
		}
	}
	b.WriteString(`]}}`)
	_, _ = w.Write([]byte(b.String()))
}
