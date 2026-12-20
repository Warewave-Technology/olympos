package arm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
)

// Scope is the only token scope Clouds asks for.
const Scope = "https://management.azure.com/.default"

// Limits of a call (SPEC §22.3).
const (
	// CallTimeout bounds one try of a call; a wait between tries is not
	// counted, the caller's context bounds it.
	CallTimeout = 60 * time.Second
	MaxBody     = 16 << 20
	// MaxRetries is how often a call is tried again: after a 408, 429,
	// 500, 502, 503 or 504 answer, or a transport error.
	MaxRetries = 3
	// MaxThrottleWait is the longest wait Azure may ask for. Cost
	// Management asked for up to 53 s in the v0.10.0-rc.1 lab test. A
	// longer one is not waited: the call fails, and the run continues
	// next time.
	MaxThrottleWait = 90 * time.Second
	maxRetryDelay   = 60 * time.Second
	maxPages        = 1000
)

// Options build a Client.
type Options struct {
	Credential azcore.TokenCredential
	// Transport replaces the package's HTTP transport under the guard
	// (tests: a recorder). The guard is always there.
	Transport http.RoundTripper
	// RetryDelay is the base delay between retries when Azure does not say
	// how long to wait (default 2 s).
	RetryDelay time.Duration
}

// Client calls ARM through the allowlist.
type Client struct {
	pl    runtime.Pipeline
	cred  azcore.TokenCredential
	delay time.Duration

	mu         sync.Mutex
	oid        string
	quotaUntil time.Time
}

// New builds a Client. Every request it sends passes Check.
func New(o Options) *Client {
	c := &Client{cred: o.Credential}
	inner := o.Transport
	if inner == nil {
		inner = newHTTPTransport()
	}
	delay := o.RetryDelay
	if delay == 0 {
		delay = 2 * time.Second
	}
	c.delay = delay
	// azcore's retry policy is off: it reads only Retry-After,
	// retry-after-ms and x-ms-retry-after-ms, and Cost Management throttles
	// with its own headers. Client.do retries, in one place.
	c.pl = runtime.NewPipeline("olympos-clouds", "v1", runtime.PipelineOptions{
		PerRetry: []policy.Policy{runtime.NewBearerTokenPolicy(o.Credential, []string{Scope}, nil)},
	}, &policy.ClientOptions{
		Transport: guard{inner: inner, oid: c.ObjectID},
		Retry:     policy.RetryOptions{MaxRetries: -1},
	})
	return c
}

// Credential is the client's token credential (to read the token's
// claims; the token is cached by the credential).
func (c *Client) Credential() azcore.TokenCredential { return c.cred }

// SetObjectID sets the identity's own object ID, the only one whose role
// assignments may be read.
func (c *Client) SetObjectID(oid string) {
	c.mu.Lock()
	c.oid = strings.ToLower(oid)
	c.mu.Unlock()
}

// ObjectID is the identity's object ID, or "".
func (c *Client) ObjectID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.oid
}

// ResponseError is a non-2xx answer of ARM.
type ResponseError struct {
	Status  int
	Code    string
	Message string
	// RetryAfter is how long Azure asked to wait (RetryAfter), or 0.
	RetryAfter time.Duration
}

func (e *ResponseError) Error() string {
	s := fmt.Sprintf("azure: %d", e.Status)
	if e.Code != "" {
		s = fmt.Sprintf("azure: %d %s: %s", e.Status, e.Code, e.Message)
	}
	if e.RetryAfter > 0 {
		s += fmt.Sprintf(" (Azure asked to wait %d s)", int64(e.RetryAfter.Round(time.Second)/time.Second))
	}
	return s
}

// Throttled reports whether err is a 429 of ARM that was not waited out:
// the retries ran out, or the wait was too long for the cap or the
// caller's deadline.
func Throttled(err error) bool {
	var re *ResponseError
	return errors.As(err, &re) && re.Status == http.StatusTooManyRequests
}

// Forbidden reports whether err is a 401 or 403 of ARM: the identity may
// not read it.
func Forbidden(err error) bool {
	var re *ResponseError
	return errors.As(err, &re) && (re.Status == http.StatusForbidden || re.Status == http.StatusUnauthorized)
}

// Get reads path (with query, which must hold api-version) into out.
func (c *Client) Get(ctx context.Context, path string, query url.Values, out any) error {
	return c.do(ctx, http.MethodGet, "https://"+Host+path+"?"+query.Encode(), nil, out)
}

// Post sends body (JSON) to path and reads the answer into out.
func (c *Client) Post(ctx context.Context, path string, query url.Values, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "https://"+Host+path+"?"+query.Encode(), b, out)
}

// PostNext sends body again to a nextLink (Cost Management pages a query
// that way). The link goes through the same check as every request.
func (c *Client) PostNext(ctx context.Context, nextLink string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, nextLink, b, out)
}

// page is ARM's list shape.
type page struct {
	Value    []json.RawMessage `json:"value"`
	NextLink string            `json:"nextLink"`
}

// GetPages reads a list and its nextLink pages, calling each for every
// item. A nextLink goes through the same check as every request.
func (c *Client) GetPages(ctx context.Context, path string, query url.Values, each func(json.RawMessage) error) error {
	next := "https://" + Host + path + "?" + query.Encode()
	for i := 0; next != ""; i++ {
		if i == maxPages {
			return fmt.Errorf("azure: more than %d pages", maxPages)
		}
		var p page
		if err := c.do(ctx, http.MethodGet, next, nil, &p); err != nil {
			return err
		}
		for _, v := range p.Value {
			if err := each(v); err != nil {
				return err
			}
		}
		next = p.NextLink
	}
	return nil
}

// retryStatus are the answers tried again.
var retryStatus = map[int]bool{http.StatusRequestTimeout: true, http.StatusTooManyRequests: true, http.StatusInternalServerError: true,
	http.StatusBadGateway: true, http.StatusServiceUnavailable: true, http.StatusGatewayTimeout: true}

// do sends a call and tries it again, at most MaxRetries times, after a
// retryStatus answer or a transport error. It waits as long as Azure asks
// (RetryAfter), else an exponential delay; it does not start a wait
// longer than MaxThrottleWait or past ctx's deadline, and returns the
// last answer's error instead.
func (c *Client) do(ctx context.Context, method, rawURL string, body []byte, out any) error {
	for try := 0; ; try++ {
		if err := c.waitQuota(ctx); err != nil {
			return err
		}
		status, h, b, err := c.try(ctx, method, rawURL, body)
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		var wait time.Duration
		switch {
		case err != nil:
			var nr interface{ NonRetriable() }
			if errors.As(err, &nr) {
				return err
			}
		case status >= 200 && status <= 299:
			if out == nil {
				return nil
			}
			if err := json.Unmarshal(b, out); err != nil {
				return fmt.Errorf("azure: answer does not decode: %w", err)
			}
			return nil
		default:
			re := &ResponseError{Status: status, RetryAfter: RetryAfter(h)}
			var e struct {
				Error struct{ Code, Message string } `json:"error"`
			}
			if json.Unmarshal(b, &e) == nil {
				re.Code, re.Message = e.Error.Code, trim(e.Error.Message, 300)
			}
			if !retryStatus[status] {
				return re
			}
			err, wait = re, re.RetryAfter
		}
		if try == MaxRetries {
			return err
		}
		if wait <= 0 {
			wait = backoff(c.delay, try)
		}
		if wait > MaxThrottleWait {
			return err
		}
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < wait {
			return err
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// try sends a call once and reads its answer; CallTimeout bounds it.
func (c *Client) try(ctx context.Context, method, rawURL string, body []byte) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	req, err := runtime.NewRequest(ctx, method, rawURL)
	if err != nil {
		return 0, nil, nil, nonRetriable{err}
	}
	if body != nil {
		if err := req.SetBody(streamingNopCloser(bytes.NewReader(body)), "application/json"); err != nil {
			return 0, nil, nil, nonRetriable{err}
		}
	}
	resp, err := c.pl.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	c.noteQuota(resp.Header)
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return 0, nil, nil, err
	}
	if len(b) > MaxBody {
		return 0, nil, nil, nonRetriable{fmt.Errorf("azure: answer over %d MiB", MaxBody>>20)}
	}
	return resp.StatusCode, resp.Header, b, nil
}

type nonRetriable struct{ error }

func (nonRetriable) NonRetriable() {}

func (e nonRetriable) Unwrap() error { return e.error }

// backoff is the delay before try+1 when Azure does not say: base ×
// (2^(try+1) − 1), ±25 %, at most maxRetryDelay.
func backoff(base time.Duration, try int) time.Duration {
	d := base * time.Duration(int64(1)<<(try+1)-1)
	d = time.Duration(float64(d) * (0.75 + rand.Float64()/2))
	if d > maxRetryDelay {
		d = maxRetryDelay
	}
	return d
}

// RetryAfter is how long an answer asks to wait: the largest of
// Retry-After (seconds or an HTTP date), retry-after-ms,
// x-ms-retry-after-ms and every x-ms-ratelimit-…-retry-after (seconds),
// which Cost Management sends instead of Retry-After
// (x-ms-ratelimit-microsoft.costmanagement-clienttype-retry-after and
// …-entity-retry-after). 0 when none is readable.
func RetryAfter(h http.Header) time.Duration {
	var d time.Duration
	max := func(v time.Duration) {
		if v > d {
			d = v
		}
	}
	parse := func(s string, unit time.Duration) time.Duration {
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil || math.IsNaN(f) || f <= 0 || f*float64(unit) > float64(24*time.Hour) {
			return 0
		}
		return time.Duration(f * float64(unit))
	}
	for k, vs := range h {
		if len(vs) == 0 {
			continue
		}
		v := vs[0]
		switch k = strings.ToLower(k); {
		case k == "retry-after":
			if s := parse(v, time.Second); s > 0 {
				max(s)
			} else if t, err := http.ParseTime(v); err == nil {
				max(time.Until(t))
			}
		case k == "retry-after-ms" || k == "x-ms-retry-after-ms":
			max(parse(v, time.Millisecond))
		case strings.HasPrefix(k, "x-ms-ratelimit-") && strings.HasSuffix(k, "-retry-after"):
			max(parse(v, time.Second))
		}
	}
	return d
}

// Resource Graph's quota (docs: x-ms-user-quota-*): when none is left, the
// next call waits until it resets, at most a minute.
func (c *Client) noteQuota(h http.Header) {
	if h.Get("x-ms-user-quota-remaining") != "0" {
		return
	}
	d := parseHMS(h.Get("x-ms-user-quota-resets-after"))
	if d <= 0 || d > maxRetryDelay {
		d = 5 * time.Second
	}
	c.mu.Lock()
	c.quotaUntil = time.Now().Add(d)
	c.mu.Unlock()
}

func (c *Client) waitQuota(ctx context.Context) error {
	c.mu.Lock()
	d := time.Until(c.quotaUntil)
	c.mu.Unlock()
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// parseHMS reads "hh:mm:ss".
func parseHMS(s string) time.Duration {
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return 0
	}
	var d time.Duration
	for i, unit := range []time.Duration{time.Hour, time.Minute, time.Second} {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return 0
		}
		d += time.Duration(n) * unit
	}
	return d
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }

func streamingNopCloser(r *bytes.Reader) io.ReadSeekCloser { return nopCloser{r} }
