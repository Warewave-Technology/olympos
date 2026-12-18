package nats

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// keptFindings diagnoses s with a lag finding of a deleted consumer and a
// limit finding of a deleted stream, both in account acc, and says which
// of them were kept: kept only when a cut of s may have left them out.
func keptFindings(t *testing.T, s *queues.Snapshot, acc string) (consumer, stream bool) {
	t.Helper()
	prev := []queues.Finding{
		{Rule: queues.RuleConsumerLag, Key: acc + "/GONE/w", Severity: queues.SevWarn, Account: acc, Stream: "GONE", Consumer: "w",
			Title: "lag", FirstSeen: at.Add(-time.Hour), Active: true},
		{Rule: queues.RuleStreamLimit, Key: acc + "/GONE", Severity: queues.SevWarn, Account: acc, Stream: "GONE",
			Title: "limit", FirstSeen: at.Add(-time.Hour), Active: true},
	}
	fs := queues.Diagnose(queues.DiagnoseInput{Now: at, Interval: 30 * time.Second, Snapshot: s, Expected: 3, Rules: queues.DefaultRules(),
		Consumers: map[queues.ReaderID][]queues.ConsumerSample{}, Servers: map[string][]queues.ServerSample{}, Prev: prev})
	for _, f := range fs {
		consumer = consumer || f.Rule == queues.RuleConsumerLag && f.Account == acc && f.Stream == "GONE"
		stream = stream || f.Rule == queues.RuleStreamLimit && f.Account == acc && f.Stream == "GONE"
	}
	return
}

func collectWith(t *testing.T, lim queues.Limits, gs map[string]*golden) *queues.Snapshot {
	t.Helper()
	p := &Provider{Now: func() time.Time { return at }, Limits: lim}
	s, err := p.Collect(context.Background(), queues.Target{Name: "bus", Pods: want3, Expected: 3}, newFake(gs))
	if err != nil {
		t.Fatal(err)
	}
	s.Held.Release()
	return s
}

// TestAccountsOverTheLimitCutOnlyConnections: on a cluster with more
// accounts than queues.maxAccounts, the accounts past the limit leave out
// their connections, and their streams and consumers only where a server
// read /jsz one account at a time. A deleted stream's and consumer's
// findings resolve when no stream could be missing
// (docs/security-review-v0.9.md finding 25).
func TestAccountsOverTheLimitCutOnlyConnections(t *testing.T) {
	// The 2.11 cluster lists $G, APP, OPS and SYS; with a limit of 2,
	// OPS and SYS are past it.
	const line = "accounts: 4 listed, 2 read"
	s := collectWith(t, queues.Limits{Accounts: 2}, cluster211(t))
	t.Logf("every /jsz read: health %s, %d streams, %d consumers, truncated %q", s.Health, len(s.Destinations), len(s.Readers), s.Truncated)
	if !slices.Equal(s.Truncated, []string{line}) || len(s.Cuts) != 1 || s.Cuts[0].Streams || s.Cuts[0].Consumers {
		t.Fatalf("truncated %q, cuts %+v", s.Truncated, s.Cuts)
	}
	for _, acc := range []string{"APP", "OPS"} {
		if c, st := keptFindings(t, s, acc); c || st {
			t.Errorf("%s: kept consumer %v, stream %v", acc, c, st)
		}
	}

	// n2's whole /jsz is over the agent's cap: it reads $G and APP one
	// at a time, not OPS or SYS.
	gs := cluster211(t)
	gs["n2"].over[normalize(jszFull)] = errOverCap
	s = collectWith(t, queues.Limits{Accounts: 2}, gs)
	t.Logf("n2 read one account at a time: truncated %q, cuts %+v", s.Truncated, s.Cuts)
	i := slices.Index(s.Truncated, line)
	if i < 0 || !s.Cuts[i].Streams || !slices.Equal(s.Cuts[i].Accounts, []string{"OPS", "SYS"}) {
		t.Fatalf("truncated %q, cuts %+v", s.Truncated, s.Cuts)
	}
	if c, st := keptFindings(t, s, "OPS"); !c || !st {
		t.Errorf("OPS: kept consumer %v, stream %v", c, st)
	}
	if c, st := keptFindings(t, s, "APP"); c || st {
		t.Errorf("APP: kept consumer %v, stream %v", c, st)
	}
}

// TestRefusedNamesCutTheirStreams: the cut for the account names the
// agent refuses names them as the snapshot's streams carry them, so that
// it covers each account it left out; past maxRefused names it covers
// every account (docs/security-review-v0.9.md finding 26).
func TestRefusedNamesCutTheirStreams(t *testing.T) {
	long := strings.Repeat("L", 300)
	many := make([]string, 0, maxRefused+2)
	for i := range maxRefused + 2 {
		many = append(many, fmt.Sprintf("team %03d", i))
	}
	for _, c := range []struct {
		name     string
		accounts []string
		finding  string // the account as a stream of it is stored
		note     string
	}{
		{"a space inside", []string{"APP", "Sales Team"}, "Sales Team", "account Sales Team"},
		{"a letter outside ASCII", []string{"APP", "Müşteri"}, "Müşteri", "account Müşteri"},
		{"a trailing space", []string{"APP", "Billing "}, clean("Billing ", maxName), "account Billing"},
		{"a tab inside", []string{"APP", "Bill\ting"}, clean("Bill\ting", maxName), "account Billing"},
		{"300 bytes", []string{"APP", long}, clean(long, maxName), "account " + long[:64]},
		{"the 101st of 102 refused", append([]string{"APP"}, many...), "team 100", "102 accounts (team 000, team 001, team 002 and 99 more)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			gs := cluster211(t)
			n2 := gs["n2"]
			n2.over[normalize(jszFull)] = errOverCap
			body, _ := json.Marshal(map[string]any{"system_account": "SYS", "accounts": c.accounts})
			n2.over["/accountz"] = queues.Response{Status: 200, JSON: true, Body: body}
			s := collectWith(t, queues.Limits{}, gs)
			if cons, st := keptFindings(t, s, c.finding); !cons || !st {
				t.Errorf("kept consumer %v, stream %v; truncated %q", cons, st, s.Truncated)
			}
			if !slices.ContainsFunc(s.Truncated, func(l string) bool { return strings.Contains(l, "/jsz for "+c.note+" (") }) {
				t.Errorf("truncated %q", s.Truncated)
			}
		})
	}
}
