package anomaly

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/promread"
)

const (
	// principal is who asks, for the share of a cluster's slots.
	principal = "system:anomalies"
	pointStep = 15 * time.Minute
	// maxObject is the longest object kept, in bytes.
	maxObject = 512
)

// Querier reads a cluster's Prometheus (promread.Reader).
type Querier interface {
	Do(ctx context.Context, q promread.Query) (*promread.Answer, error)
}

// object names a series, false when it cannot be kept: label values are a
// cluster's data and may be anything.
func (s Signal) object(labels map[string]string) (string, bool) {
	if len(s.Labels) == 0 {
		return "", true
	}
	parts := make([]string, len(s.Labels))
	for i, l := range s.Labels {
		if parts[i] = labels[l]; parts[i] == "" {
			return "", false
		}
	}
	o := strings.Join(parts, "/")
	return o, len(o) <= maxObject && !strings.ContainsRune(o, 0) // PostgreSQL's text has no NUL
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// readNow reads the signal's value of each object at t.
func readNow(ctx context.Context, q Querier, cluster uuid.UUID, s Signal, t time.Time) (map[string]float64, error) {
	ans, err := q.Do(ctx, promread.Query{Cluster: cluster, Principal: principal, Endpoint: promread.EPQuery, Expr: s.Now, Time: t})
	if err != nil {
		return nil, err
	}
	out := map[string]float64{}
	for _, x := range ans.Series {
		if o, ok := s.object(x.Labels); ok && len(x.Values) > 0 && finite(x.Values[0].V) {
			out[o] = x.Values[0].V
		}
	}
	return out, nil
}

// readDay reads one day of the signal's past around hour: from 30 minutes
// before it to 30 minutes after it, day days earlier (1 is yesterday).
func readDay(ctx context.Context, q Querier, cluster uuid.UUID, s Signal, hour time.Time, day int) (map[string][Points]float64, error) {
	start := hour.Add(-30*time.Minute - time.Duration(day)*24*time.Hour)
	ans, err := q.Do(ctx, promread.Query{Cluster: cluster, Principal: principal, Endpoint: promread.EPQueryRange, Expr: s.Past,
		Start: start, End: start.Add((Points - 1) * pointStep), Step: pointStep})
	if err != nil {
		return nil, err
	}
	out := map[string][Points]float64{}
	for _, x := range ans.Series {
		o, ok := s.object(x.Labels)
		if !ok {
			continue
		}
		points := NoPast()[0]
		for _, v := range x.Values {
			i := (v.T - float64(start.Unix())) / pointStep.Seconds()
			if i >= 0 && i < Points && i == math.Trunc(i) && finite(v.V) {
				points[int(i)] = v.V
			}
		}
		out[o] = points
	}
	return out, nil
}

// traefikScraped says whether a Traefik answers for its metrics at t: only
// then does a service that is missing have no requests.
func traefikScraped(ctx context.Context, q Querier, cluster uuid.UUID, t time.Time) (bool, error) {
	ans, err := q.Do(ctx, promread.Query{Cluster: cluster, Principal: principal, Endpoint: promread.EPQuery,
		Expr: `count(traefik_config_reloads_total)`, Time: t})
	return err == nil && len(ans.Series) > 0, err
}
