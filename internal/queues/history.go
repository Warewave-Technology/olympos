package queues

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/httpx"
)

// serverStat is what the last hour of a server's samples says.
type serverStat struct {
	// Rates over the last two samples in which it answered; rated is
	// false when there are not two (or a counter went back: a restart).
	// down: its newest sample says it does not answer now, so it has no
	// rate now (the last one it had is not shown, nor added to the
	// cluster's).
	rated, down        bool
	in, out, inB, outB float64
	// Increases in the last hour (a counter that went back counts from 0).
	slow1h, apiErr1h int64
}

// serverStats reads the last hour of the server samples of the clusters:
// per cluster, per server (pod).
func (a *API) serverStats(ctx context.Context, clusters []uuid.UUID, now time.Time) (map[uuid.UUID]map[string]*serverStat, error) {
	out := map[uuid.UUID]map[string]*serverStat{}
	if len(clusters) == 0 {
		return out, nil
	}
	rows, err := a.DB.Query(ctx, `SELECT queue_cluster_id, server, ts, up, in_msgs, out_msgs, in_bytes, out_bytes, slow_consumers, js_api_errors
		FROM queue_server_samples
		WHERE queue_cluster_id = ANY($1) AND ts > $2 AND ts <= $3
		ORDER BY queue_cluster_id, server, ts`, clusters, now.Add(-time.Hour), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type sample struct {
		ts                                time.Time
		in, out, inB, outB, slow, apiErrs *int64
	}
	var curID uuid.UUID
	curServer := ""
	var prev, last *sample
	var cur *serverStat
	inc := func(a, b *int64) int64 {
		if a == nil || b == nil {
			return 0
		}
		if *b < *a {
			return *b
		}
		return *b - *a
	}
	for rows.Next() {
		var id uuid.UUID
		var server string
		var up bool
		s := &sample{}
		if err := rows.Scan(&id, &server, &s.ts, &up, &s.in, &s.out, &s.inB, &s.outB, &s.slow, &s.apiErrs); err != nil {
			return nil, err
		}
		if id != curID || server != curServer {
			curID, curServer, prev, last = id, server, nil, nil
			if out[id] == nil {
				out[id] = map[string]*serverStat{}
			}
			cur = &serverStat{}
			out[id][server] = cur
		}
		// Only the samples in which it answered have numbers; the newest
		// says whether it answers now.
		cur.down = !up
		if !up {
			continue
		}
		if last != nil {
			cur.slow1h += inc(last.slow, s.slow)
			cur.apiErr1h += inc(last.apiErrs, s.apiErrs)
		}
		prev, last = last, s
		if prev != nil {
			rate := func(a, b *int64) (float64, bool) {
				dt := last.ts.Sub(prev.ts).Seconds()
				if a == nil || b == nil || *b < *a || dt <= 0 {
					return 0, false
				}
				return float64(*b-*a) / dt, true
			}
			in, ok1 := rate(prev.in, last.in)
			o, ok2 := rate(prev.out, last.out)
			ib, ok3 := rate(prev.inB, last.inB)
			ob, ok4 := rate(prev.outB, last.outB)
			cur.rated = ok1 && ok2 && ok3 && ok4
			cur.in, cur.out, cur.inB, cur.outB = in, o, ib, ob
		}
	}
	return out, rows.Err()
}

// History is a time series with its markers (GET …/history).
type History struct {
	Resolution  string    `json:"resolution"` // sample, hourly
	StepSeconds int64     `json:"step_seconds"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	Points      []Point   `json:"points"`
	Markers     []Marker  `json:"markers"`
}

// Point is one bucket: the highest value of each series in it.
type Point struct {
	At     time.Time          `json:"at"`
	Values map[string]float64 `json:"values"`
}

// Marker is an event on the chart.
type Marker struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"` // ack_pending_max, leader_change, server_restart
	Text string    `json:"text"`
}

// Bounds of a series.
const (
	// maxPoints is about how many buckets a series has.
	maxPoints = 240
	// maxMarkers is the most markers of each kind.
	maxMarkers = 50
)

func (a *API) retention(ctx context.Context) (sample, hourly time.Duration) {
	sample, hourly = a.SampleRetention, a.HourlyRetention
	if a.Settings != nil {
		c := a.Settings.Get(ctx)
		sample, hourly = c.SampleRetention, c.HourlyRetention
	}
	if sample <= 0 {
		sample = DefaultSampleRetention
	}
	if hourly <= 0 {
		hourly = DefaultHourlyRetention
	}
	return
}

// historyReader is a consumer as the history reads it: without its
// clients and details.
type historyReader struct {
	Reader
	Clients skip `json:"clients"`
	Details skip `json:"details"`
}

func (a *API) history(w http.ResponseWriter, r *http.Request) {
	// The servers, and of the consumer asked for what its ack pending is
	// held to: the consumers are decoded one at a time and only that one
	// is kept (docs/security-review-v0.9.md finding 17).
	qv := r.URL.Query()
	readers := &keep[historyReader]{ok: func(x *historyReader) bool {
		return qv.Get("kind") == "consumer" && x.Account == qv.Get("account") && x.Destination == qv.Get("stream") &&
			x.Name == qv.Get("consumer")
	}}
	l, ok := a.one(w, r, read{keys: []string{partNodes, partReaders}, decode: func(l *loaded, data snapParts) error {
		if err := parts(data, nil, &l.Snap.Nodes, nil, readers, nil); err != nil {
			return err
		}
		for _, x := range readers.items {
			l.Snap.Readers = append(l.Snap.Readers, x.Reader)
		}
		return nil
	}})
	if !ok {
		return
	}
	kind := qv.Get("kind")
	now := a.now().UTC()
	fields := map[string]string{}
	from, err := time.Parse(time.RFC3339, qv.Get("from"))
	if err != nil {
		fields["from"] = "A time (RFC 3339)."
	}
	to := now
	if s := qv.Get("to"); s != "" {
		if to, err = time.Parse(time.RFC3339, s); err != nil {
			fields["to"] = "A time (RFC 3339)."
		}
	}
	sampleRet, hourlyRet := a.retention(r.Context())
	if len(fields) == 0 {
		switch {
		case !from.Before(to):
			fields["from"] = "Before to."
		case from.Before(now.Add(-hourlyRet - time.Hour)):
			fields["from"] = fmt.Sprintf("At most %d days ago: older values are not kept.", int(hourlyRet.Hours()/24))
		}
	}
	if kind != "server" && kind != "stream" && kind != "consumer" {
		fields["kind"] = "One of server, stream, consumer."
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "Invalid series.", fields)
		return
	}
	from, to = from.UTC(), to.UTC()
	h := History{Resolution: "sample", From: from, To: to, Points: []Point{}, Markers: []Marker{}}
	if from.Before(now.Add(-sampleRet)) {
		h.Resolution = "hourly"
	}
	step := to.Sub(from) / maxPoints
	if h.Resolution == "hourly" {
		step = max(step.Truncate(time.Hour), time.Hour)
	} else {
		step = max(step.Truncate(time.Second), time.Second)
	}
	h.StepSeconds = int64(step / time.Second)
	ctx := r.Context()
	switch kind {
	case "server":
		err = a.serverHistory(ctx, l, qv.Get("server"), &h, step)
	case "stream":
		err = a.streamHistory(ctx, l, qv.Get("account"), qv.Get("stream"), &h, step)
	case "consumer":
		err = a.consumerHistory(ctx, l, qv.Get("account"), qv.Get("stream"), qv.Get("consumer"), &h, step)
	}
	if err == errNoSeries {
		httpx.NotFound(w)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

var errNoSeries = fmt.Errorf("no such series")

func interval(step time.Duration) string { return fmt.Sprintf("%d seconds", int64(step/time.Second)) }

// points reads buckets: the query's first column is the bucket, the others
// the series named by names, in order.
func (a *API) points(ctx context.Context, h *History, names []string, q string, args ...any) error {
	rows, err := a.DB.Query(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		vals := make([]*float64, len(names))
		var at time.Time
		dest := []any{&at}
		for i := range vals {
			dest = append(dest, &vals[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		p := Point{At: at.UTC(), Values: map[string]float64{}}
		for i, v := range vals {
			if v != nil {
				p.Values[names[i]] = *v
			}
		}
		h.Points = append(h.Points, p)
	}
	return rows.Err()
}

func (a *API) destinationID(ctx context.Context, l *loaded, account, stream string) (int64, error) {
	var id int64
	err := a.DB.QueryRow(ctx, `SELECT id FROM queue_destinations WHERE queue_cluster_id = $1 AND account = $2 AND name = $3`,
		l.ID, account, stream).Scan(&id)
	if err != nil {
		return 0, errNoSeries
	}
	return id, nil
}

func (a *API) serverHistory(ctx context.Context, l *loaded, server string, h *History, step time.Duration) error {
	pod := ""
	for _, n := range l.Snap.Nodes {
		if n.Pod == server || n.Name == server {
			pod = n.Pod
		}
	}
	if pod == "" {
		for _, p := range l.Pods {
			if p == server {
				pod = p
			}
		}
	}
	if pod == "" {
		return errNoSeries
	}
	names := []string{"cpu_pct", "mem_bytes", "connections", "storage_used"}
	var err error
	if h.Resolution == "hourly" {
		err = a.points(ctx, h, names, `SELECT date_bin($4::text::interval, hour, $2) AS b, max(cpu_max), max(mem_max), max(connections_max),
			max(storage_used_max)
			FROM queue_server_hourly WHERE queue_cluster_id = $1 AND server = $5 AND hour >= $2 AND hour <= $3
			GROUP BY b ORDER BY b`, l.ID, h.From, h.To, interval(step), pod)
	} else {
		err = a.points(ctx, h, names, `SELECT date_bin($4::text::interval, ts, $2) AS b, max(cpu), max(mem_bytes), max(connections),
			max(storage_used)
			FROM queue_server_samples WHERE queue_cluster_id = $1 AND server = $5 AND ts >= $2 AND ts <= $3
			GROUP BY b ORDER BY b`, l.ID, h.From, h.To, interval(step), pod)
	}
	if err != nil {
		return err
	}
	return a.restartMarkers(ctx, l, pod, h)
}

func (a *API) streamHistory(ctx context.Context, l *loaded, account, stream string, h *History, step time.Duration) error {
	id, err := a.destinationID(ctx, l, account, stream)
	if err != nil {
		return err
	}
	names := []string{"messages", "bytes", "first_seq", "last_seq"}
	if h.Resolution == "hourly" {
		err = a.points(ctx, h, names, `SELECT date_bin($4::text::interval, hour, $2) AS b, max(messages_max), max(bytes_max), max(first_seq),
			max(last_seq)
			FROM queue_stream_hourly WHERE destination_id = $1 AND hour >= $2 AND hour <= $3
			GROUP BY b ORDER BY b`, id, h.From, h.To, interval(step))
	} else {
		err = a.points(ctx, h, names, `SELECT date_bin($4::text::interval, ts, $2) AS b, max(messages), max(bytes), max(first_seq), max(last_seq)
			FROM queue_stream_samples WHERE destination_id = $1 AND ts >= $2 AND ts <= $3
			GROUP BY b ORDER BY b`, id, h.From, h.To, interval(step))
	}
	if err != nil {
		return err
	}
	if err := a.leaderMarkers(ctx, id, stream, h); err != nil {
		return err
	}
	return a.restartMarkers(ctx, l, "", h)
}

func (a *API) consumerHistory(ctx context.Context, l *loaded, account, stream, consumer string, h *History, step time.Duration) error {
	dest, err := a.destinationID(ctx, l, account, stream)
	if err != nil {
		return err
	}
	var id int64
	if err := a.DB.QueryRow(ctx, `SELECT id FROM queue_readers WHERE destination_id = $1 AND name = $2`, dest, consumer).Scan(&id); err != nil {
		return errNoSeries
	}
	names := []string{"pending", "ack_pending", "redelivered", "waiting"}
	if h.Resolution == "hourly" {
		err = a.points(ctx, h, names, `SELECT date_bin($4::text::interval, hour, $2) AS b, max(pending_max), max(ack_pending_max),
			max(redelivered_max), max(waiting_max)
			FROM queue_consumer_hourly WHERE reader_id = $1 AND hour >= $2 AND hour <= $3
			GROUP BY b ORDER BY b`, id, h.From, h.To, interval(step))
	} else {
		err = a.points(ctx, h, names, `SELECT date_bin($4::text::interval, ts, $2) AS b, max(pending), max(ack_pending), max(redelivered),
			max(waiting)
			FROM queue_consumer_samples WHERE reader_id = $1 AND ts >= $2 AND ts <= $3
			GROUP BY b ORDER BY b`, id, h.From, h.To, interval(step))
	}
	if err != nil {
		return err
	}
	// Ack pending reached the consumer's max_ack_pending (as it is now):
	// the first bucket of each run at the max.
	var maxAck int64
	for _, r := range l.Snap.Readers {
		if r.Account == account && r.Destination == stream && r.Name == consumer {
			maxAck = r.MaxInFlight
		}
	}
	if maxAck > 0 {
		was := false
		for _, p := range h.Points {
			at := p.Values["ack_pending"] >= float64(maxAck)
			if at && !was && len(h.Markers) < maxMarkers {
				h.Markers = append(h.Markers, Marker{At: p.At, Kind: "ack_pending_max",
					Text: fmt.Sprintf("ack pending hits max (%d)", maxAck)})
			}
			was = at
		}
	}
	if err := a.leaderMarkers(ctx, dest, stream, h); err != nil {
		return err
	}
	return a.restartMarkers(ctx, l, "", h)
}

// leaderMarkers marks each change of the stream's leader (from the
// samples; hourly values keep no leader).
func (a *API) leaderMarkers(ctx context.Context, dest int64, stream string, h *History) error {
	if h.Resolution != "sample" {
		return nil
	}
	rows, err := a.DB.Query(ctx, `SELECT ts, prev, leader FROM (
			SELECT ts, leader, lag(leader) OVER (ORDER BY ts) AS prev FROM queue_stream_samples
			WHERE destination_id = $1 AND ts >= $2 AND ts <= $3) x
		WHERE prev <> '' AND leader <> '' AND prev <> leader ORDER BY ts LIMIT $4`, dest, h.From, h.To, maxMarkers)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var at time.Time
		var prev, leader string
		if err := rows.Scan(&at, &prev, &leader); err != nil {
			return err
		}
		h.Markers = append(h.Markers, Marker{At: at.UTC(), Kind: "leader_change", Text: fmt.Sprintf("%s leader %s → %s", stream, prev, leader)})
	}
	return rows.Err()
}

// restartMarkers marks each server restart (one server, or all when pod is
// empty): a new started_at in the samples, or the hourly restarts.
func (a *API) restartMarkers(ctx context.Context, l *loaded, pod string, h *History) error {
	names := l.serverNames()
	var q string
	if h.Resolution == "hourly" {
		q = `SELECT hour, server FROM queue_server_hourly
			WHERE queue_cluster_id = $1 AND hour >= $2 AND hour <= $3 AND restarts > 0 AND ($4 = '' OR server = $4)
			ORDER BY hour LIMIT $5`
	} else {
		q = `SELECT ts, server FROM (
				SELECT ts, server, started_at, lag(started_at) OVER (PARTITION BY server ORDER BY ts) AS prev
				FROM queue_server_samples
				WHERE queue_cluster_id = $1 AND ts >= $2 AND ts <= $3 AND started_at IS NOT NULL AND ($4 = '' OR server = $4)) x
			WHERE prev IS NOT NULL AND prev <> started_at ORDER BY ts LIMIT $5`
	}
	rows, err := a.DB.Query(ctx, q, l.ID, h.From, h.To, pod, maxMarkers)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var at time.Time
		var server string
		if err := rows.Scan(&at, &server); err != nil {
			return err
		}
		if n := names[server]; n != "" {
			server = n
		}
		h.Markers = append(h.Markers, Marker{At: at.UTC(), Kind: "server_restart", Text: server + " restarted"})
	}
	return rows.Err()
}
