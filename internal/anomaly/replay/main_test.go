package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/anomaly"
)

var now = time.Date(2026, 3, 10, 13, 7, 0, 0, time.UTC)

// fakeProm has one namespace, whose CPU was 3.1 for 40 minutes a day ago,
// and refuses everything a replay must not do.
func fakeProm(t *testing.T) *httptest.Server {
	t.Helper()
	spike := now.Add(-24 * time.Hour)
	value := func(at time.Time) string {
		if !at.Before(spike) && at.Before(spike.Add(40*time.Minute)) {
			return "3.1"
		}
		return "1"
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/prom/api/v1/query" && r.URL.Path != "/prom/api/v1/query_range" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		q := r.URL.Query()
		unix := func(name string) time.Time {
			f, err := strconv.ParseFloat(q.Get(name), 64)
			if err != nil {
				t.Errorf("%s=%q", name, q.Get(name))
			}
			return time.Unix(int64(f), 0)
		}
		result := []any{}
		if q.Get("query") == anomaly.Signals[0].Now {
			x := map[string]any{"metric": map[string]string{"namespace": "secret-customer"}}
			if strings.HasSuffix(r.URL.Path, "_range") {
				step, _ := strconv.Atoi(q.Get("step"))
				values := []any{}
				for at := unix("start"); !at.After(unix("end")); at = at.Add(time.Duration(step) * time.Second) {
					values = append(values, []any{at.Unix(), value(at)})
				}
				x["values"] = values
			} else {
				x["value"] = []any{unix("time").Unix(), value(unix("time"))}
			}
			result = append(result, x)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": result}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestReplay(t *testing.T) {
	srv := fakeProm(t)
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-url", srv.URL + "/prom/", "-days", "2"}, &out, now); err != nil {
		t.Fatal(err)
	}
	findings, summary, ok := strings.Cut(out.String(), "\n\n")
	lines := strings.Split(findings, "\n")
	if !ok || len(lines) != 2 { // the head and one finding
		t.Fatalf("%s", out.String())
	}
	if f := strings.Join(strings.Fields(lines[1]), " "); f != "2026-03-09 13:10 50m cpu secret-customer 3.1 cores 1 cores normal" {
		t.Errorf("finding %q", f)
	}
	if !strings.Contains(strings.Join(strings.Fields(summary), " "), "cpu 1 2.0 3.5 ok") || !strings.Contains(summary, "no_data") {
		t.Errorf("summary\n%s", summary)
	}
}

func TestReplayHidesNames(t *testing.T) {
	srv := fakeProm(t)
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-url", srv.URL + "/prom", "-days", "2", "-hide-names"}, &out, now); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "secret-customer") || !strings.Contains(out.String(), "object-1") {
		t.Errorf("%s", out.String())
	}
}

func TestReplayFails(t *testing.T) {
	for _, args := range [][]string{{}, {"-url", "ftp://x"}, {"-url", "http://x", "-days", "0"}, {"-url", "http://x", "-days", "31"}} {
		if err := run(context.Background(), args, &bytes.Buffer{}, now); err == nil {
			t.Errorf("%v is taken", args)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, "<html>sign in</html>")
	}))
	defer srv.Close()
	if err := run(context.Background(), []string{"-url", srv.URL}, &bytes.Buffer{}, now); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a sign-in page: %v", err)
	}
}

// A query Prometheus refuses is shown with its reason: the tool is where a
// new query is tried.
func TestReplayShowsWhatPrometheusRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprint(w, `{"status":"error","errorType":"bad_data","error":"parse error: unexpected x"}`)
	}))
	defer srv.Close()
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-url", srv.URL, "-days", "1"}, &out, now); err != nil {
		t.Fatal(err)
	}
	var hidden bytes.Buffer
	if err := run(context.Background(), []string{"-url", srv.URL, "-days", "1", "-hide-names"}, &hidden, now); err != nil || strings.Contains(hidden.String(), "unexpected x") {
		t.Errorf("an error's text can hold names: %v\n%s", err, hidden.String())
	}
	if !strings.Contains(out.String(), `cpu: Prometheus answered "parse error: unexpected x"`) || !strings.Contains(out.String(), "not_checked query") {
		t.Errorf("%s", out.String())
	}
}

// Days whose past Prometheus does not keep judge nothing: they must not
// make the numbers look better.
func TestReplayCountsTheDaysItCouldJudge(t *testing.T) {
	full := fakeProm(t)
	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		full.Config.Handler.ServeHTTP(rec, r)
		var body struct {
			Status string `json:"status"`
			Data   struct {
				Result []map[string]any `json:"result"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		keeps := float64(now.Add(-6 * 24 * time.Hour).Unix())
		for _, x := range body.Data.Result {
			if vals, ok := x["values"].([]any); ok {
				kept := []any{}
				for _, v := range vals {
					if v.([]any)[0].(float64) >= keeps {
						kept = append(kept, v)
					}
				}
				x["values"] = kept
			}
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer short.Close()
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-url", short.URL + "/prom", "-days", "10"}, &out, now); err != nil {
		t.Fatal(err)
	}
	// 6 days are kept: the last 2 of the 10 have 4 days of past.
	if s := strings.Join(strings.Fields(out.String()), " "); !strings.Contains(s, "cpu 1 2.0 3.") {
		t.Errorf("%s", out.String())
	}
}

func TestReplayShowsWhatItHasWhenItFails(t *testing.T) {
	full := fakeProm(t)
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n++; n > 4000 { // after the finding, before the end
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		full.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	var out bytes.Buffer
	err := run(context.Background(), []string{"-url", srv.URL + "/prom", "-days", "2"}, &out, now)
	if err == nil || !strings.Contains(err.Error(), "502") || !strings.Contains(out.String(), "secret-customer") {
		t.Errorf("%v\n%s", err, out.String())
	}
}
