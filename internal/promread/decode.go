package promread

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

// Sample is one point: a Unix time in seconds and a value. NaN and the
// infinities are written as null.
type Sample struct {
	T float64
	V float64
}

// MarshalJSON writes [t, v], v null when it is not a finite number.
func (s Sample) MarshalJSON() ([]byte, error) {
	t := strconv.FormatFloat(s.T, 'f', -1, 64)
	if math.IsNaN(s.V) || math.IsInf(s.V, 0) {
		return []byte("[" + t + ",null]"), nil
	}
	return []byte("[" + t + "," + strconv.FormatFloat(s.V, 'g', -1, 64) + "]"), nil
}

// UnmarshalJSON reads [t, v], v null for NaN.
func (s *Sample) UnmarshalJSON(b []byte) error {
	var raw [2]*float64
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if raw[0] == nil {
		return errors.New("a sample without its time")
	}
	s.T, s.V = *raw[0], math.NaN()
	if raw[1] != nil {
		s.V = *raw[1]
	}
	return nil
}

// Series is one series of a query's answer.
type Series struct {
	Labels map[string]string `json:"labels"`
	Values []Sample          `json:"values"`
}

// Result is a decoded answer. Label values and annotations are data: shown
// as text, never as markup.
type Result struct {
	ResultType string              `json:"result_type,omitempty"` // matrix, vector, scalar, string
	Series     []Series            `json:"series,omitempty"`      // matrix and vector (one value each)
	Scalar     *Sample             `json:"scalar,omitempty"`
	Values     []string            `json:"values,omitempty"`     // labels, label values
	LabelSets  []map[string]string `json:"label_sets,omitempty"` // series
	Raw        json.RawMessage     `json:"raw,omitempty"`        // alerts, rules, buildinfo, runtimeinfo
	Warnings   []string            `json:"warnings,omitempty"`
	// Bytes is the size of the answer as read.
	Bytes int64 `json:"bytes"`
}

// PromError is an error Prometheus answered with (status "error").
type PromError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

func (e *PromError) Error() string { return "prometheus: " + e.Type + ": " + e.Message }

// ErrTimeout: Prometheus, or the agent on its behalf, gave up within the
// query's timeout.
var ErrTimeout = errors.New("Prometheus did not answer within the query's timeout")

// errTooLarge stops a read at the first byte past the cap.
type errTooLarge struct{ max int64 }

func (e errTooLarge) Error() string { return fmt.Sprintf("answer over %d bytes", e.max) }

// countingReader counts what it reads, stops past max and takes the bytes
// it reads from a budget (take returns false when the budget is spent).
type countingReader struct {
	r    io.Reader
	n    int64
	max  int64
	take func(int64) bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		if c.n > c.max {
			return 0, errTooLarge{c.max}
		}
		if c.take != nil && !c.take(int64(n)) {
			return 0, errBudget
		}
	}
	return n, err
}

var errBudget = errors.New("decoding budget spent")

// decode reads an answer of ep, stopping at the first series past
// maxSeries (or value past MaxListValues) and the first byte past
// maxBytes: what is over a cap is refused, never cut.
func decode(ep Endpoint, body io.Reader, maxSeries int, maxBytes int64, take func(int64) bool) (*Result, error) {
	cr := &countingReader{r: body, max: maxBytes, take: take}
	dec := json.NewDecoder(cr)
	dec.UseNumber()
	res := &Result{}
	var status, errType, errMsg string
	err := func() error {
		if err := expectDelim(dec, '{'); err != nil {
			return err
		}
		for dec.More() {
			k, err := key(dec)
			if err != nil {
				return err
			}
			switch k {
			case "status":
				if err := dec.Decode(&status); err != nil {
					return err
				}
			case "errorType":
				if err := dec.Decode(&errType); err != nil {
					return err
				}
			case "error":
				if err := dec.Decode(&errMsg); err != nil {
					return err
				}
			case "warnings", "infos":
				var w []string
				if err := dec.Decode(&w); err != nil {
					return err
				}
				if k == "warnings" && len(w) <= 20 {
					res.Warnings = w
				}
			case "data":
				if err := decodeData(dec, ep, res, maxSeries); err != nil {
					return err
				}
			default:
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
			}
		}
		return expectDelim(dec, '}')
	}()
	res.Bytes = cr.n
	var tl errTooLarge
	switch {
	case errors.As(err, &tl):
		return nil, &Refusal{Limit: LimitBytes, Max: maxBytes, Got: cr.n}
	case err != nil:
		var r *Refusal
		if errors.As(err, &r) || errors.Is(err, errBudget) {
			return nil, err
		}
		if status == "error" {
			break
		}
		return nil, fmt.Errorf("decode Prometheus answer: %w", err)
	}
	if status == "error" {
		// A query that times out while Prometheus reads its series is an
		// "execution" error: "expanding series: context deadline exceeded".
		if errType == "timeout" || strings.Contains(errMsg, context.DeadlineExceeded.Error()) {
			return nil, ErrTimeout
		}
		return nil, &PromError{Type: errType, Message: truncateText(errMsg, 1024)}
	}
	if status != "success" {
		return nil, errors.New("decode Prometheus answer: no status")
	}
	return res, nil
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != want {
		return fmt.Errorf("expected %c", want)
	}
	return nil
}

func key(dec *json.Decoder) (string, error) {
	t, err := dec.Token()
	if err != nil {
		return "", err
	}
	k, ok := t.(string)
	if !ok {
		return "", errors.New("expected a key")
	}
	return k, nil
}

func decodeData(dec *json.Decoder, ep Endpoint, res *Result, maxSeries int) error {
	switch ep {
	case EPQuery, EPQueryRange:
		if err := expectDelim(dec, '{'); err != nil {
			return err
		}
		for dec.More() {
			k, err := key(dec)
			if err != nil {
				return err
			}
			switch k {
			case "resultType":
				if err := dec.Decode(&res.ResultType); err != nil {
					return err
				}
			case "result":
				if err := decodeResult(dec, res, maxSeries); err != nil {
					return err
				}
			default:
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
			}
		}
		return expectDelim(dec, '}')
	case EPSeries:
		if err := expectDelim(dec, '['); err != nil {
			return err
		}
		for dec.More() {
			if len(res.LabelSets) >= maxSeries {
				return &Refusal{Limit: LimitSeries, Max: int64(maxSeries), Got: int64(maxSeries + 1)}
			}
			var m map[string]string
			if err := dec.Decode(&m); err != nil {
				return err
			}
			res.LabelSets = append(res.LabelSets, m)
		}
		return expectDelim(dec, ']')
	case EPLabels, EPLabelValues:
		if err := expectDelim(dec, '['); err != nil {
			return err
		}
		for dec.More() {
			if len(res.Values) >= MaxListValues {
				return &Refusal{Limit: LimitSeries, Max: MaxListValues, Got: MaxListValues + 1}
			}
			var v string
			if err := dec.Decode(&v); err != nil {
				return err
			}
			res.Values = append(res.Values, v)
		}
		return expectDelim(dec, ']')
	}
	return dec.Decode(&res.Raw)
}

// wireSeries is a series as Prometheus writes it.
type wireSeries struct {
	Metric map[string]string `json:"metric"`
	Values [][2]any          `json:"values"`
	One    [2]any            `json:"value"`
}

func decodeResult(dec *json.Decoder, res *Result, maxSeries int) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok || d != '[' {
		return errors.New("expected a result array")
	}
	if res.ResultType == "scalar" || res.ResultType == "string" {
		// [t, "v"], already inside the array.
		var parts []any
		for dec.More() {
			var x any
			if err := dec.Decode(&x); err != nil {
				return err
			}
			parts = append(parts, x)
		}
		if len(parts) == 2 && res.ResultType == "scalar" {
			if s, ok := sample([2]any{parts[0], parts[1]}); ok {
				res.Scalar = &s
			}
		}
		return expectDelim(dec, ']')
	}
	for dec.More() {
		if len(res.Series) >= maxSeries {
			return &Refusal{Limit: LimitSeries, Max: int64(maxSeries), Got: int64(maxSeries + 1)}
		}
		var w wireSeries
		if err := dec.Decode(&w); err != nil {
			return err
		}
		s := Series{Labels: w.Metric}
		if s.Labels == nil {
			s.Labels = map[string]string{}
		}
		if w.One[0] != nil {
			if p, ok := sample(w.One); ok {
				s.Values = []Sample{p}
			}
		}
		for _, v := range w.Values {
			if p, ok := sample(v); ok {
				s.Values = append(s.Values, p)
			}
		}
		res.Series = append(res.Series, s)
	}
	return expectDelim(dec, ']')
}

// sample reads [t, "v"]; t a JSON number, v a string Prometheus formats
// (NaN, +Inf and -Inf included).
func sample(p [2]any) (Sample, bool) {
	var t float64
	switch x := p[0].(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return Sample{}, false
		}
		t = f
	default:
		return Sample{}, false
	}
	vs, ok := p[1].(string)
	if !ok {
		return Sample{}, false
	}
	v, err := strconv.ParseFloat(vs, 64)
	if err != nil {
		return Sample{}, false
	}
	return Sample{T: t, V: v}, true
}
