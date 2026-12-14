//go:build dev

package approvals_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/approvals"
)

// docs/security-review-v0.8.md, findings 1 and 3: the preflight limit counts
// the values it fingerprints, and refusals write at most one row a minute.

// creates is a draft of n new keys on secret/app/db, each with a value.
func creates(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = map[string]any{"mount": "secret/", "path": "app/db", "key": fmt.Sprintf("K%02d", i), "op": "create", "base_version": 3,
			"value": fmt.Sprintf("guess-%02d", i)}
	}
	return out
}

func (e *env) preflightCode(c *apitest.Client, vault uuid.UUID, items []map[string]any) int {
	e.T.Helper()
	code, raw := c.Raw("POST", preflightPath, draft(vault, items, nil))
	e.bodies = append(e.bodies, raw)
	if code == http.StatusTooManyRequests {
		var body map[string]any
		_ = json.Unmarshal([]byte(raw), &body)
		if body["code"] != "rate_limited" {
			e.T.Fatalf("429 without rate_limited: %s", raw)
		}
	}
	return code
}

// retryAfter sends a preflight and returns its status and Retry-After.
func (e *env) retryAfter(c *apitest.Client, body map[string]any) (int, string) {
	e.T.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", e.Srv.URL+preflightPath, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", c.CSRF)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		e.T.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	e.bodies = append(e.bodies, string(raw))
	return resp.StatusCode, resp.Header.Get("Retry-After")
}

func (e *env) rateLimitedRows() []map[string]any {
	e.T.Helper()
	rows, err := e.DB.Query(context.Background(), `SELECT object_type, object_id, details FROM activity_log
		WHERE action = 'cr.preflight' AND details->>'outcome' = 'rate_limited' ORDER BY at, id`)
	if err != nil {
		e.T.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var typ, obj string
		var d map[string]any
		if err := rows.Scan(&typ, &obj, &d); err != nil {
			e.T.Fatal(err)
		}
		d["_object"] = typ + ":" + obj
		out = append(out, d)
	}
	return out
}

// The limiter counts fingerprinted values: a full draft of 50 passes, then
// 30 values a minute (one every 2 s), per principal.
func TestPreflightRateLimitCountsValues(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	other := e.Login(e.Principal("oli", "Member", "vault-maker"))
	t0 := e.now
	if code := e.preflightCode(maker, e.prod, creates(approvals.MaxItems)); code != http.StatusOK {
		t.Fatalf("a full draft: %d %s", code, e.bodies[len(e.bodies)-1])
	}
	if code := e.preflightCode(maker, e.prod, creates(1)); code != http.StatusTooManyRequests {
		t.Fatalf("one more value at once: %d", code)
	}
	for i := 1; i <= 30; i++ {
		e.now = t0.Add(time.Duration(i) * 2 * time.Second)
		if code := e.preflightCode(maker, e.prod, creates(1)); code != http.StatusOK {
			t.Fatalf("value %d of the minute: %d", i, code)
		}
	}
	if code := e.preflightCode(maker, e.prod, creates(1)); code != http.StatusTooManyRequests {
		t.Fatalf("the 31st value of the minute: %d", code)
	}
	// A draft without a new value still counts as one.
	del := []map[string]any{{"mount": "secret/", "path": "app/db", "key": "OLD", "op": "delete", "base_version": 3}}
	if code := e.preflightCode(maker, e.prod, del); code != http.StatusTooManyRequests {
		t.Fatalf("a delete over the limit: %d", code)
	}
	// Two values need two tokens: one is not enough.
	e.now = e.now.Add(2 * time.Second)
	if code := e.preflightCode(maker, e.prod, creates(2)); code != http.StatusTooManyRequests {
		t.Fatalf("two values with one token: %d", code)
	}
	if code := e.preflightCode(other, e.prod, creates(approvals.MaxItems)); code != http.StatusOK {
		t.Fatalf("another principal: %d", code)
	}
	e.assertNoCanary()
}

// The limiter runs before the vault is loaded, and Retry-After says when
// the draft's values fit.
func TestPreflightRateLimitBeforeVault(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	if code := e.preflightCode(maker, e.prod, creates(approvals.MaxItems)); code != http.StatusOK {
		t.Fatalf("a full draft: %d", code)
	}
	code, raw := maker.Raw("POST", preflightPath, draft(uuid.New(), creates(1), nil))
	if code != http.StatusTooManyRequests {
		t.Fatalf("an unknown vault over the limit: %d %s", code, raw)
	}
	if rows := e.rateLimitedRows(); len(rows) != 0 {
		t.Fatalf("a row for a vault the caller cannot see: %v", rows)
	}
	if code, after := e.retryAfter(maker, draft(e.prod, creates(10), nil)); code != http.StatusTooManyRequests || after != "20" {
		t.Fatalf("ten values: %d Retry-After %q", code, after)
	}
}

// Over the limit, the cr.preflight row is written at most once a minute per
// principal, with the number of calls refused since the previous one.
func TestPreflightRateLimitedRowsThrottled(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	if code := e.preflightCode(maker, e.prod, creates(approvals.MaxItems)); code != http.StatusOK {
		t.Fatalf("a full draft: %d", code)
	}
	t0 := e.now
	for i := 0; i < 100; i++ {
		e.now = t0.Add(time.Duration(i) * 500 * time.Millisecond)
		if code := e.preflightCode(maker, e.prod, creates(approvals.MaxItems)); code != http.StatusTooManyRequests {
			t.Fatalf("call %d: %d", i+1, code)
		}
	}
	rows := e.rateLimitedRows()
	if len(rows) != 1 {
		t.Fatalf("100 refused calls in a minute wrote %d rows", len(rows))
	}
	if r := rows[0]; r["_object"] != "vault:"+e.prod.String() || r["refused"] != float64(1) {
		t.Fatalf("first row: %v", r)
	}
	// A minute after the first row, the next refusal writes the second,
	// with the 99 refused since and itself.
	e.now = t0.Add(time.Minute)
	if code := e.preflightCode(maker, e.prod, creates(approvals.MaxItems)); code != http.StatusTooManyRequests {
		t.Fatalf("after a minute: %d", code)
	}
	rows = e.rateLimitedRows()
	if len(rows) != 2 || rows[1]["refused"] != float64(100) {
		t.Fatalf("rows after a minute: %v", rows)
	}
	for _, r := range rows {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), "hm:") || strings.Contains(string(raw), "value") || strings.Contains(string(raw), "guess") {
			t.Fatalf("a rate_limited row carries a value or fingerprint: %s", raw)
		}
	}
	e.assertNoCanary()
}

// A draft over MaxItems is refused by validation (422) whatever the bucket
// holds: it spends no token, fingerprints nothing and writes no row.
func TestPreflightOverMaxItemsSpendsNothing(t *testing.T) {
	e := newEnv(t)
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	tooMany := creates(approvals.MaxItems + 1)
	preflightRows := func() int {
		var n int
		if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE action = 'cr.preflight'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	over := func(when string) {
		t.Helper()
		code, raw := maker.Raw("POST", preflightPath, draft(e.prod, tooMany, nil))
		e.bodies = append(e.bodies, raw)
		if code != http.StatusUnprocessableEntity || strings.Contains(raw, "hm:") {
			t.Fatalf("%d items, bucket %s: %d %s", approvals.MaxItems+1, when, code, raw)
		}
	}
	// Full bucket: refused, and the bucket is still full afterwards.
	over("full")
	if n := preflightRows(); n != 0 {
		t.Fatalf("rows after a refused draft: %d", n)
	}
	if code := e.preflightCode(maker, e.prod, creates(approvals.MaxItems)); code != http.StatusOK {
		t.Fatalf("a full draft after the refused one: %d", code)
	}
	// Empty bucket: still 422, not 429, and no rate_limited row.
	over("empty")
	if n := preflightRows(); n != 1 {
		t.Fatalf("rows: %d, want only the full draft's", n)
	}
	if code := e.preflightCode(maker, e.prod, creates(1)); code != http.StatusTooManyRequests {
		t.Fatalf("the bucket is not empty: %d", code)
	}
	for _, b := range e.bodies {
		if strings.Contains(b, "guess-50") {
			t.Fatal("a value in a response")
		}
	}
}
