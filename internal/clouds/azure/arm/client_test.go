package arm_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure/armtest"
)

const (
	oid = "5b0f1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b"
	tid = "11111111-2222-4333-8444-555555555555"
)

func client(t *testing.T) (*arm.Client, *armtest.Recorder, *armtest.Credential) {
	rec := armtest.New(t, oid)
	cred := &armtest.Credential{OID: oid, TID: tid}
	c := arm.New(arm.Options{Credential: cred, Transport: rec, RetryDelay: time.Millisecond})
	c.SetObjectID(oid)
	return c, rec, cred
}

func subsQuery() url.Values { return url.Values{"api-version": {arm.APIVersionResources}} }

// Tokens are asked for the ARM scope only, never Graph.
func TestTokenScopeIsARMOnly(t *testing.T) {
	c, rec, cred := client(t)
	rec.JSON("GET", "/subscriptions", 200, `{"value":[]}`)
	if err := c.Get(context.Background(), "/subscriptions", subsQuery(), nil); err != nil {
		t.Fatal(err)
	}
	for _, s := range cred.Scopes() {
		if len(s) != 1 || s[0] != arm.Scope {
			t.Fatalf("scopes %v", s)
		}
	}
	if len(cred.Scopes()) == 0 {
		t.Fatal("no token asked for")
	}
}

// A refused request never reaches the transport and is not retried.
func TestRefusedIsNotSentOrRetried(t *testing.T) {
	var sent atomic.Int32
	cred := &armtest.Credential{OID: oid, TID: tid}
	c := arm.New(arm.Options{Credential: cred, RetryDelay: time.Millisecond, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		sent.Add(1)
		return nil, errors.New("sent")
	})})
	start := time.Now()
	err := c.Post(context.Background(), "/subscriptions/"+sub()+"/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st/listKeys",
		url.Values{"api-version": {"2023-01-01"}}, map[string]any{}, nil)
	var refused *arm.Refused
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "list") {
		t.Fatalf("err %v", err)
	}
	if sent.Load() != 0 || time.Since(start) > 2*time.Second {
		t.Fatalf("sent %d times in %v", sent.Load(), time.Since(start))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func sub() string { return "8f21a3d4-0000-4c1e-9a02-00000000c04a" }

// nextLink pages are followed through the same check; one to another host
// is refused.
func TestPagesFollowNextLinkThroughTheCheck(t *testing.T) {
	c, rec, _ := client(t)
	n := 0
	rec.Handle("GET", "/subscriptions", func(r *http.Request) (int, http.Header, []byte) {
		n++
		if r.URL.Query().Get("$skiptoken") == "" {
			return 200, nil, []byte(`{"value":[{"subscriptionId":"a"}],"nextLink":"https://management.azure.com/subscriptions?api-version=2022-12-01&%24skiptoken=p2"}`)
		}
		return 200, nil, []byte(`{"value":[{"subscriptionId":"b"}]}`)
	})
	var got []string
	err := c.GetPages(context.Background(), "/subscriptions", subsQuery(), func(raw json.RawMessage) error {
		var s struct{ SubscriptionID string }
		_ = json.Unmarshal(raw, &s)
		got = append(got, s.SubscriptionID)
		return nil
	})
	if err != nil || strings.Join(got, ",") != "a,b" || n != 2 {
		t.Fatalf("got %v err %v n %d", got, err, n)
	}

	c2, rec2, _ := client(t)
	rec2.JSON("GET", "/subscriptions", 200, `{"value":[],"nextLink":"https://evil.example/subscriptions?api-version=2022-12-01"}`)
	var refused *arm.Refused
	if err := c2.GetPages(context.Background(), "/subscriptions", subsQuery(), func(json.RawMessage) error { return nil }); !errors.As(err, &refused) {
		t.Fatalf("nextLink to another host: %v", err)
	}
}

// 429 is retried after Retry-After; an ARM error is decoded; 403 is
// Forbidden.
func TestThrottlingAndErrors(t *testing.T) {
	c, rec, _ := client(t)
	n := 0
	rec.Handle("GET", "/subscriptions", func(*http.Request) (int, http.Header, []byte) {
		n++
		if n == 1 {
			return 429, http.Header{"Retry-After": {"1"}}, []byte(`{"error":{"code":"TooManyRequests","message":"slow down"}}`)
		}
		return 200, nil, []byte(`{"value":[]}`)
	})
	start := time.Now()
	if err := c.Get(context.Background(), "/subscriptions", subsQuery(), nil); err != nil || n != 2 || time.Since(start) < time.Second {
		t.Fatalf("err %v n %d after %v", err, n, time.Since(start))
	}

	c2, rec2, _ := client(t)
	rec2.JSON("GET", "/tenants", 403, `{"error":{"code":"AuthorizationFailed","message":"no"}}`)
	err := c2.Get(context.Background(), "/tenants", subsQuery(), nil)
	var re *arm.ResponseError
	if !errors.As(err, &re) || re.Code != "AuthorizationFailed" || !arm.Forbidden(err) {
		t.Fatalf("err %v", err)
	}
}

// A redirect is not followed: it is an answer like any other.
func TestRedirectIsNotFollowed(t *testing.T) {
	c, rec, _ := client(t)
	rec.Handle("GET", "/subscriptions", func(*http.Request) (int, http.Header, []byte) {
		return 302, http.Header{"Location": {"https://evil.example/x"}}, nil
	})
	err := c.Get(context.Background(), "/subscriptions", subsQuery(), nil)
	var re *arm.ResponseError
	if !errors.As(err, &re) || re.Status != 302 || len(rec.Calls()) != 1 {
		t.Fatalf("err %v calls %v", err, rec.Calls())
	}
}

// An answer over 16 MiB fails and is not used in part.
func TestAnswerOverTheCap(t *testing.T) {
	c, rec, _ := client(t)
	big := `{"value":["` + strings.Repeat("x", arm.MaxBody) + `"]}`
	rec.JSON("GET", "/subscriptions", 200, big)
	var out struct{ Value []string }
	if err := c.Get(context.Background(), "/subscriptions", subsQuery(), &out); err == nil || len(out.Value) != 0 {
		t.Fatalf("err %v", err)
	}
}

// Resource Graph's quota: when none is left, the next call waits for the
// reset.
func TestResourceGraphQuotaWaits(t *testing.T) {
	c, rec, _ := client(t)
	rec.Handle("POST", "/providers/Microsoft.ResourceGraph/resources", func(*http.Request) (int, http.Header, []byte) {
		h := http.Header{}
		h.Set("x-ms-user-quota-remaining", "0")
		h.Set("x-ms-user-quota-resets-after", "00:00:01")
		return 200, h, []byte(`{"data":[]}`)
	})
	q := url.Values{"api-version": {arm.APIVersionResourceGraph}}
	if err := c.Post(context.Background(), "/providers/Microsoft.ResourceGraph/resources", q, map[string]string{"query": "resources"}, nil); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := c.Post(context.Background(), "/providers/Microsoft.ResourceGraph/resources", q, map[string]string{"query": "resources"}, nil); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 900*time.Millisecond {
		t.Fatalf("did not wait: %v", time.Since(start))
	}
}

// The token transport reaches only the Entra authority and the managed
// identity endpoint.
func TestTokenTransport(t *testing.T) {
	ok := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
	})
	tt := arm.TokenTransport(ok)
	for _, u := range []string{
		"https://login.microsoftonline.com/" + tid + "/oauth2/v2.0/token",
		"https://login.microsoftonline.com/common/discovery/instance?api-version=1.1",
		"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=x",
	} {
		r, _ := http.NewRequest("POST", u, strings.NewReader("x"))
		if _, err := tt.Do(r); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{
		"https://graph.microsoft.com/v1.0/me",
		"https://management.azure.com/subscriptions?api-version=2022-12-01",
		"http://login.microsoftonline.com/x/oauth2/v2.0/token",
		"https://login.microsoftonline.com.evil.example/x",
		"https://login.microsoftonline.com:8443/x",
		"http://169.254.169.254/metadata/instance",
		"https://evil.example/token",
	} {
		r, _ := http.NewRequest("POST", u, strings.NewReader("x"))
		if _, err := tt.Do(r); err == nil {
			t.Errorf("%s: allowed", u)
		}
	}
}
