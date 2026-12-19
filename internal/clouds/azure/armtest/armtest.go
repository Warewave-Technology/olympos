// Package armtest serves recorded Azure answers to the Clouds code in tests.
// Its Recorder is the inner round tripper of arm.Client: it checks every
// request against the allowlist itself, and a call outside the allowlist or
// not recorded fails the test.
package armtest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
)

// Handler answers one recorded call.
type Handler func(r *http.Request) (status int, header http.Header, body []byte)

// Recorder serves recorded answers by method and lower-cased path.
type Recorder struct {
	T testing.TB
	// OID is the identity's object ID the allowlist is checked with.
	OID string

	mu       sync.Mutex
	handlers map[string]Handler
	calls    []string
}

// New returns an empty Recorder.
func New(t testing.TB, oid string) *Recorder {
	return &Recorder{T: t, OID: oid, handlers: map[string]Handler{}}
}

func key(method, path string) string { return method + " " + strings.ToLower(path) }

// Handle records h for method and path.
func (r *Recorder) Handle(method, path string, h Handler) {
	r.mu.Lock()
	r.handlers[key(method, path)] = h
	r.mu.Unlock()
}

// JSON records a fixed answer.
func (r *Recorder) JSON(method, path string, status int, body string) {
	r.Handle(method, path, func(*http.Request) (int, http.Header, []byte) { return status, nil, []byte(body) })
}

// File records the content of a file as a 200 answer.
func (r *Recorder) File(method, path, file string) {
	b, err := os.ReadFile(file)
	if err != nil {
		r.T.Fatal(err)
	}
	r.Handle(method, path, func(*http.Request) (int, http.Header, []byte) { return 200, nil, b })
}

// Calls are the calls made so far, "METHOD /path?query".
func (r *Recorder) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// RoundTrip implements http.RoundTripper.
func (r *Recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := arm.Check(req, r.OID); err != nil {
		r.T.Errorf("call outside the allowlist reached the transport: %v", err)
		return nil, err
	}
	r.mu.Lock()
	r.calls = append(r.calls, req.Method+" "+req.URL.Path+"?"+req.URL.RawQuery)
	h, ok := r.handlers[key(req.Method, req.URL.Path)]
	r.mu.Unlock()
	if !ok {
		r.T.Errorf("unrecorded Azure call %s %s", req.Method, req.URL)
		return response(req, 404, nil, []byte(`{"error":{"code":"NotRecorded","message":"not recorded"}}`)), nil
	}
	if req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(b))
	}
	status, hdr, body := h(req)
	return response(req, status, hdr, body), nil
}

func response(req *http.Request, status int, hdr http.Header, body []byte) *http.Response {
	if hdr == nil {
		hdr = http.Header{}
	}
	if hdr.Get("Content-Type") == "" {
		hdr.Set("Content-Type", "application/json")
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: hdr, Request: req,
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
}

// Credential is a fake token credential whose token carries oid and tid
// claims, as Entra's do. It records the scopes asked for.
type Credential struct {
	OID, TID string
	Err      error

	mu     sync.Mutex
	scopes [][]string
}

// GetToken implements azcore.TokenCredential.
func (c *Credential) GetToken(_ context.Context, o policy.TokenRequestOptions) (azcore.AccessToken, error) {
	c.mu.Lock()
	c.scopes = append(c.scopes, append([]string(nil), o.Scopes...))
	c.mu.Unlock()
	if c.Err != nil {
		return azcore.AccessToken{}, c.Err
	}
	return azcore.AccessToken{Token: Token(c.OID, c.TID), ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// Scopes are the scopes asked for so far.
func (c *Credential) Scopes() [][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]string(nil), c.scopes...)
}

// Token is an unsigned JWT with oid and tid claims.
func Token(oid, tid string) string {
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	p, _ := json.Marshal(map[string]string{"oid": oid, "tid": tid, "aud": "https://management.azure.com"})
	return enc.EncodeToString(h) + "." + enc.EncodeToString(p) + ".c2ln"
}
