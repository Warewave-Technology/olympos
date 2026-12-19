package arm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	CallTimeout   = 60 * time.Second
	MaxBody       = 16 << 20
	maxRetryDelay = 60 * time.Second
	maxPages      = 1000
)

// Options build a Client.
type Options struct {
	Credential azcore.TokenCredential
	// Transport replaces the package's HTTP transport under the guard
	// (tests: a recorder). The guard is always there.
	Transport http.RoundTripper
	// RetryDelay is the base delay between retries (default 2 s).
	RetryDelay time.Duration
}

// Client calls ARM through the allowlist.
type Client struct {
	pl   runtime.Pipeline
	cred azcore.TokenCredential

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
	c.pl = runtime.NewPipeline("olympos-clouds", "v1", runtime.PipelineOptions{
		PerRetry: []policy.Policy{runtime.NewBearerTokenPolicy(o.Credential, []string{Scope}, nil)},
	}, &policy.ClientOptions{
		Transport: guard{inner: inner, oid: c.ObjectID},
		Retry: policy.RetryOptions{MaxRetries: 3, RetryDelay: delay, MaxRetryDelay: maxRetryDelay,
			StatusCodes: []int{http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
				http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout}},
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
}

func (e *ResponseError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("azure: %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("azure: %d", e.Status)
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

func (c *Client) do(ctx context.Context, method, rawURL string, body []byte, out any) error {
	if err := c.waitQuota(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	req, err := runtime.NewRequest(ctx, method, rawURL)
	if err != nil {
		return err
	}
	if body != nil {
		if err := req.SetBody(streamingNopCloser(bytes.NewReader(body)), "application/json"); err != nil {
			return err
		}
	}
	resp, err := c.pl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	c.noteQuota(resp.Header)
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return err
	}
	if len(b) > MaxBody {
		return fmt.Errorf("azure: answer over %d MiB", MaxBody>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		re := &ResponseError{Status: resp.StatusCode}
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil {
			re.Code, re.Message = e.Error.Code, trim(e.Error.Message, 300)
		}
		return re
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("azure: answer does not decode: %w", err)
	}
	return nil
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
