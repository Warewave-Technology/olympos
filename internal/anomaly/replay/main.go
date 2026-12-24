// Command replay runs the anomaly check over days that have passed, and
// prints what Metrics would have listed (docs/design/metrics-anomalies.md).
// It is a development tool, in no package or image: it reads one Prometheus
// directly, with GET only, one query at a time, and stores nothing.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/anomaly"
	"github.com/Warewave-Technology/olympos/internal/promread"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, time.Now()); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		_, _ = fmt.Fprintln(os.Stderr, "replay:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer, now time.Time) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	base := fs.String("url", "", "the Prometheus to read, e.g. http://127.0.0.1:9090")
	days := fs.Int("days", 3, "how many days to replay, 1 to 30; Prometheus must keep 7 more")
	hide := fs.Bool("hide-names", false, "print object-1, object-2, … in place of names")
	if err := fs.Parse(args); err != nil {
		return err
	}
	u, err := url.Parse(*base)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return errors.New("-url must be the http(s) address of a Prometheus")
	}
	if *days < 1 || *days > 30 {
		return errors.New("-days must be 1 to 30")
	}
	p := &prometheus{base: u, client: &http.Client{Timeout: 40 * time.Second}, slowest: map[string]time.Duration{}, errors: map[string]string{}}
	kept := &memory{states: map[string]anomaly.SignalState{}, judged: map[string]time.Duration{}}
	checker := &anomaly.Checker{Q: p, Store: kept}
	end := now.UTC().Truncate(anomaly.CheckEvery)
	var failed error
	for t := end.Add(-time.Duration(*days) * 24 * time.Hour); !t.After(end); t = t.Add(anomaly.CheckEvery) {
		kept.sweep(t)
		if _, err := checker.Check(ctx, uuid.Nil, t); err != nil {
			failed, end = fmt.Errorf("stopped at %s: %w", t.Format(time.RFC3339), err), t
			break
		}
	}
	return errors.Join(report(out, kept, p, end, *hide), failed)
}

func report(out io.Writer, kept *memory, p *prometheus, end time.Time, hide bool) error {
	names := map[string]string{}
	name := func(object string) string {
		switch {
		case object == "":
			return "Traefik"
		case !hide:
			return strings.Map(func(r rune) rune { // a label value may be anything
				if unicode.IsPrint(r) {
					return r
				}
				return '?'
			}, object)
		case names[object] == "":
			names[object] = "object-" + strconv.Itoa(len(names)+1)
		}
		return names[object]
	}
	units, count := map[string]string{}, map[string]int{}
	for _, s := range anomaly.Signals {
		units[s.ID] = s.Unit
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "STARTED (UTC)\tFOR\tSIGNAL\tOBJECT\tPEAK\tUSUALLY\tEND")
	for _, f := range kept.all {
		count[f.Signal]++
		until, reason := end, "open"
		if f.EndedAt != nil {
			until, reason = *f.EndedAt, f.EndReason
		}
		usual := format(f.UsualLow, units[f.Signal])
		if high := format(f.UsualHigh, units[f.Signal]); high != usual {
			usual += " – " + high
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", f.StartedAt.Format("2006-01-02 15:04"), length(until.Sub(f.StartedAt)), f.Signal,
			name(f.Object), format(f.Peak, units[f.Signal]), usual, reason)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(w, "SIGNAL\tFINDINGS\tDAYS JUDGED\tA WEEK\tLAST STATE\tSLOWEST QUERY")
	total := 0.0
	for _, s := range anomaly.Signals {
		st := kept.states[s.ID]
		state := strings.TrimSpace(st.State + " " + st.Reason)
		if state == "" {
			state = "not reached"
		}
		// Only the time that could be judged counts: a Prometheus that keeps
		// too little would else look like a quiet one.
		judged, week := kept.judged[s.ID].Hours()/24, "–"
		if judged > 0 {
			rate := float64(count[s.ID]) / judged * 7
			total += rate
			week = fmt.Sprintf("%.1f", rate)
		}
		_, _ = fmt.Fprintf(w, "%s\t%d\t%.1f\t%s\t%s\t%s\n", s.ID, count[s.ID], judged, week, state, p.slowest[s.ID].Round(time.Millisecond))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, s := range anomaly.Signals {
		if e := p.errors[s.ID]; e != "" && !hide { // it can hold label values
			_, _ = fmt.Fprintf(out, "\n%s: Prometheus answered %q\n", s.ID, e)
		}
	}
	_, err := fmt.Fprintf(out, "\n%d findings, %.1f a week. %d queries.\n", len(kept.all), total, p.asked)
	return err
}

func length(d time.Duration) string {
	if d >= time.Hour {
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

func format(v float64, unit string) string {
	switch unit {
	case "bytes":
		return fmt.Sprintf("%.2f GiB", v/(1<<30))
	case "percentunit":
		return fmt.Sprintf("%.1f %%", v*100)
	case "cores":
		return strconv.FormatFloat(round(v), 'f', -1, 64) + " cores"
	case "reqps":
		return strconv.FormatFloat(round(v), 'f', -1, 64) + " /s"
	}
	return strconv.FormatFloat(round(v), 'f', -1, 64)
}

func round(v float64) float64 { return math.Round(v*100) / 100 }

// memory keeps the findings of one replay.
type memory struct {
	all    []anomaly.Finding
	states map[string]anomaly.SignalState
	judged map[string]time.Duration // how long each signal could be judged
}

func (m *memory) Live(context.Context, uuid.UUID) ([]anomaly.Finding, error) {
	var out []anomaly.Finding
	for _, f := range m.all {
		if f.EndedAt == nil || f.EndReason == anomaly.EndLasted && f.ReleasedAt == nil {
			out = append(out, f)
		}
	}
	return out, nil
}

func (m *memory) Save(_ context.Context, _ uuid.UUID, changed []anomaly.Finding, states []anomaly.SignalState) error {
	for _, f := range changed {
		if f.ID == 0 {
			f.ID = int64(len(m.all) + 1)
			m.all = append(m.all, f)
			continue
		}
		m.all[f.ID-1] = f
	}
	for _, s := range states {
		m.states[s.Signal] = s
		if s.State == anomaly.StateOK {
			m.judged[s.Signal] += anomaly.CheckEvery
		}
	}
	return nil
}

// sweep ends what was not known for an hour, as the server does.
func (m *memory) sweep(t time.Time) {
	for i, f := range m.all {
		if f.EndedAt == nil && t.Sub(f.LastSeenAt) > time.Hour {
			m.all[i].EndedAt, m.all[i].EndReason = &f.LastSeenAt, anomaly.EndNotKnown
		}
	}
}

// prometheus reads a Prometheus over HTTP, within the limits the server
// has for a dashboard.
type prometheus struct {
	base    *url.URL
	client  *http.Client
	asked   int
	slowest map[string]time.Duration // by signal
	errors  map[string]string        // by signal: the last answer that was an error
}

func (p *prometheus) Do(ctx context.Context, q promread.Query) (*promread.Answer, error) {
	limits := promread.DefaultLimits()
	v := url.Values{"query": {q.Expr}, "timeout": {"30s"}}
	switch q.Endpoint {
	case promread.EPQuery:
		v.Set("time", strconv.FormatInt(q.Time.Unix(), 10))
	case promread.EPQueryRange:
		v.Set("start", strconv.FormatInt(q.Start.Unix(), 10))
		v.Set("end", strconv.FormatInt(q.End.Unix(), 10))
		v.Set("step", strconv.Itoa(int(q.Step.Seconds())))
	default:
		return nil, fmt.Errorf("replay does not read %s", q.Endpoint)
	}
	u := p.base.JoinPath("api/v1", string(q.Endpoint))
	u.RawQuery = v.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	resp, err := p.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Timeout() && ctx.Err() == nil {
			return nil, promread.ErrTimeout
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Status    string `json:"status"`
		ErrorType string `json:"errorType"`
		Error     string `json:"error"`
		Data      struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  *sample           `json:"value"`
				Values []sample          `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, limits.MaxResponseBytes)).Decode(&body); err != nil {
		return nil, fmt.Errorf("%s did not answer as a Prometheus does: %s", p.base.Host, resp.Status)
	}
	p.asked++
	for _, s := range anomaly.Signals {
		if q.Expr == s.Now || q.Expr == s.Past {
			p.slowest[s.ID] = max(p.slowest[s.ID], time.Since(start))
			if body.Error != "" {
				p.errors[s.ID] = body.Error
			}
		}
	}
	switch {
	case body.ErrorType == "timeout" || strings.Contains(body.Error, context.DeadlineExceeded.Error()):
		return nil, promread.ErrTimeout
	case body.Status != "success":
		return nil, &promread.PromError{Type: body.ErrorType, Message: body.Error}
	case len(body.Data.Result) > limits.DashboardMaxSeries:
		return nil, &promread.Refusal{Limit: promread.LimitSeries, Max: int64(limits.DashboardMaxSeries), Got: int64(len(body.Data.Result))}
	}
	res := &promread.Result{}
	for _, r := range body.Data.Result {
		s := promread.Series{Labels: r.Metric}
		if r.Value != nil {
			r.Values = append(r.Values, *r.Value)
		}
		for _, x := range r.Values {
			s.Values = append(s.Values, promread.Sample(x))
		}
		res.Series = append(res.Series, s)
	}
	return &promread.Answer{Result: res, Query: q}, nil
}

// sample is a point as Prometheus writes it: [1700000000.123, "1.5"].
type sample promread.Sample

func (s *sample) UnmarshalJSON(b []byte) error {
	var raw [2]json.RawMessage
	var v string
	if err := errors.Join(json.Unmarshal(b, &raw), json.Unmarshal(raw[0], &s.T), json.Unmarshal(raw[1], &v)); err != nil {
		return err
	}
	f, err := strconv.ParseFloat(v, 64)
	s.V = f
	return err
}
