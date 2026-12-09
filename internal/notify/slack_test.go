//go:build dev

package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/secrets"
)

const canaryToken = "xoxb-111-222-CANARYslacktoken"

type slackCall struct {
	Auth        string
	Channel     string
	Text        string
	Blocks      string
	Attachments string
	Metadata    string
	Raw         string
}

type fakeSlack struct {
	mu    sync.Mutex
	calls []slackCall
	reply func(n int) string
}

func (f *fakeSlack) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/chat.postMessage") {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		// slack-go sends the bot token as the "token" form field of
		// chat.postMessage (or as a bearer header for other methods).
		auth := r.Header.Get("Authorization")
		if tok := r.Form.Get("token"); tok != "" {
			auth = "Bearer " + tok
		}
		r.Form.Del("token")
		f.mu.Lock()
		f.calls = append(f.calls, slackCall{Auth: auth, Channel: r.Form.Get("channel"), Text: r.Form.Get("text"),
			Blocks: r.Form.Get("blocks"), Attachments: r.Form.Get("attachments"), Metadata: r.Form.Get("metadata"), Raw: r.Form.Encode()})
		n := len(f.calls)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if f.reply != nil {
			_, _ = w.Write([]byte(f.reply(n)))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C0ABCDEF","ts":"1700000000.000100"}`))
	})
}

func (f *fakeSlack) all() []slackCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]slackCall(nil), f.calls...)
}

func newKV(t *testing.T) *secrets.LocalKeyVault {
	kv := &secrets.LocalKeyVault{Dir: t.TempDir()}
	if err := kv.SetSecret(context.Background(), "local", "slack-bot", []byte(canaryToken)); err != nil {
		t.Fatal(err)
	}
	return kv
}

// walk visits every JSON object in v.
func walk(v any, f func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		f(x)
		for _, c := range x {
			walk(c, f)
		}
	case []any:
		for _, c := range x {
			walk(c, f)
		}
	}
}

func TestSlackSinkBlockKit(t *testing.T) {
	fs := &fakeSlack{}
	srv := httptest.NewServer(fs.handler())
	defer srv.Close()
	sink := &notify.SlackSink{KV: newKV(t), TokenRef: "kv://local/slack-bot", APIURL: srv.URL + "/api/", Log: quiet}
	ch := notify.Channel{ID: uuid.New(), Kind: "slack", Name: "#ops", SlackChannelID: "C0ABCDEF"}
	m := notify.Message{Key: "backup.failed:run-42", EventType: notify.BackupFailed, Title: "Backup of orders-pg <prod> failed",
		Link: "https://olympos.example/backups/runs/42?tab=copies&sig=CANARYSIG888", CreatedAt: time.Now(),
		Fields: map[string]string{"cluster": "prod-aks", "error": "403 on https://acct.blob.core.windows.net/c/x?sv=2024&sig=CANARYSIG999"}}
	if err := sink.Send(context.Background(), ch, m); err != nil {
		t.Fatal(err)
	}
	calls := fs.all()
	if len(calls) != 1 {
		t.Fatalf("calls: %d", len(calls))
	}
	c := calls[0]
	if c.Auth != "Bearer "+canaryToken {
		t.Fatalf("token not resolved from key vault: %q", c.Auth)
	}
	if c.Channel != "C0ABCDEF" {
		t.Fatalf("channel %q", c.Channel)
	}
	if strings.Contains(c.Raw, canaryToken) || strings.Contains(c.Raw, "CANARYSIG999") || strings.Contains(c.Raw, "CANARYSIG888") {
		t.Fatalf("secret in message body: %s", c.Raw)
	}
	// The notification's text is mrkdwn too: escaped like the blocks.
	if c.Text != ":red_circle: Backup of orders-pg &lt;prod&gt; failed" {
		t.Fatalf("text %q", c.Text)
	}
	if !strings.Contains(c.Blocks, `?tab=copies\u0026amp;sig=[REDACTED]|Open in Olympos`) {
		t.Fatalf("& in the link not escaped: %s", c.Blocks)
	}
	if c.Attachments != "" {
		t.Fatalf("attachments: %s", c.Attachments)
	}
	if !strings.Contains(c.Blocks, "https://olympos.example/backups/runs/42") {
		t.Fatalf("link missing: %s", c.Blocks)
	}
	var blocks []any
	if err := json.Unmarshal([]byte(c.Blocks), &blocks); err != nil {
		t.Fatal(err)
	}
	var texts []string
	walk(blocks, func(o map[string]any) {
		if s, ok := o["text"].(string); ok {
			texts = append(texts, s)
		}
	})
	if all := strings.Join(texts, "\n"); !strings.Contains(all, "&lt;prod&gt;") || !strings.Contains(all, "|Open in Olympos>") {
		t.Fatalf("mrkdwn not escaped or link missing: %s", all)
	}
	walk(blocks, func(o map[string]any) {
		switch o["type"] {
		case "actions", "button", "input", "static_select", "overflow", "datepicker":
			t.Errorf("interactive element in message: %v", o)
		}
		if _, ok := o["accessory"]; ok {
			t.Errorf("accessory in message: %v", o)
		}
		if _, ok := o["action_id"]; ok {
			t.Errorf("action_id in message: %v", o)
		}
	})
	var meta struct {
		EventType    string         `json:"event_type"`
		EventPayload map[string]any `json:"event_payload"`
	}
	if err := json.Unmarshal([]byte(c.Metadata), &meta); err != nil {
		t.Fatalf("metadata: %v (%q)", err, c.Metadata)
	}
	if meta.EventType != "olympos_backup_failed" || meta.EventPayload["idempotency_key"] != "backup.failed:run-42" {
		t.Fatalf("metadata: %+v", meta)
	}
}

// A failure and a success must not look alike at a glance: the emoji
// before the title, also in the notification's text, follows the event's
// tone; a test message is a success.
func TestSlackToneAtAGlance(t *testing.T) {
	fs := &fakeSlack{}
	srv := httptest.NewServer(fs.handler())
	defer srv.Close()
	sink := &notify.SlackSink{KV: newKV(t), TokenRef: "kv://local/slack-bot", APIURL: srv.URL + "/api/", Log: quiet}
	ch := notify.Channel{SlackChannelID: "C0ABCDEF"}
	cases := []struct {
		m     notify.Message
		emoji string
	}{
		{notify.Message{EventType: notify.BackupFailed, Title: "Backup failed: shop/orders-pg"}, ":red_circle:"},
		{notify.Message{EventType: notify.BackupPartial, Title: "Backup incomplete: shop/orders-pg"}, ":warning:"},
		{notify.Message{EventType: notify.BackupSucceeded, Title: "Backup succeeded: shop/orders-pg"}, ":white_check_mark:"},
		{notify.Message{EventType: notify.GrantChanged, Title: "Grant added"}, ":information_source:"},
		{notify.Message{EventType: "test", Title: "Olympos test message", Test: true}, ":white_check_mark:"},
	}
	for _, tc := range cases {
		if err := sink.Send(context.Background(), ch, tc.m); err != nil {
			t.Fatal(err)
		}
	}
	calls := fs.all()
	for i, tc := range cases {
		c := calls[i]
		if !strings.HasPrefix(c.Text, tc.emoji+" "+tc.m.Title) {
			t.Errorf("%s: text %q, want it to start with %s", tc.m.EventType, c.Text, tc.emoji)
		}
		var blocks []struct {
			Text struct{ Text string } `json:"text"`
		}
		if err := json.Unmarshal([]byte(c.Blocks), &blocks); err != nil || len(blocks) == 0 || !strings.HasPrefix(blocks[0].Text.Text, tc.emoji+" *") {
			t.Errorf("%s: blocks %s (%v), want the title to start with %s", tc.m.EventType, c.Blocks, err, tc.emoji)
		}
	}
}

// The layout of the examples Olympos follows: the fields as a grid of two
// columns, label above value, the known ones first; long ones across the
// message; times readable; the link, the event type and the time last.
func TestSlackLayout(t *testing.T) {
	at := time.Date(2026, 12, 7, 12, 0, 2, 0, time.UTC)
	m := notify.Message{EventType: notify.BackupPartial, Title: "Backup incomplete: shop/orders-pg", CreatedAt: at,
		Link: "https://olympos.example/backups?job=1", Fields: map[string]string{
			"trigger": "schedule", "target": "shop/orders-pg", "cluster": "prod-aks", "next_attempt": "2026-12-07T12:05:02Z",
			"missing": "azure-west", "error": "azure-west: dial tcp 10.0.0.4:443: connect: connection refused",
		}}
	raw, err := json.Marshal(notify.SlackBlocks(m))
	if err != nil {
		t.Fatal(err)
	}
	var blocks []struct {
		Type     string                  `json:"type"`
		Text     *struct{ Text string }  `json:"text"`
		Fields   []struct{ Text string } `json:"fields"`
		Elements []struct{ Text string } `json:"elements"`
	}
	if err := json.Unmarshal(raw, &blocks); err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 5 {
		t.Fatalf("blocks: %s", raw)
	}
	var grid []string
	for _, f := range blocks[1].Fields {
		grid = append(grid, f.Text)
	}
	want := []string{"*Cluster:*\nprod-aks", "*Target:*\nshop/orders-pg", "*Trigger:*\nschedule", "*Next attempt:*\n2026-12-07 12:05:02 UTC"}
	if strings.Join(grid, "|") != strings.Join(want, "|") {
		t.Errorf("grid %q, want %q", grid, want)
	}
	if blocks[2].Text == nil || blocks[2].Text.Text != "*Error:*\n```azure-west: dial tcp 10.0.0.4:443: connect: connection refused```" ||
		blocks[3].Text == nil || blocks[3].Text.Text != "*Missing:*\n```azure-west```" {
		t.Errorf("wide fields: %s", raw)
	}
	if blocks[4].Type != "context" || len(blocks[4].Elements) != 1 ||
		blocks[4].Elements[0].Text != "<https://olympos.example/backups?job=1|Open in Olympos> · `backup.partial` · 2026-12-07 12:00:02 UTC" {
		t.Errorf("footer: %s", raw)
	}

	// More than 10 short fields: a second section (Slack takes 10 a section).
	many := map[string]string{}
	for i := range 12 {
		many[fmt.Sprintf("f%02d", i)] = "v"
	}
	raw, _ = json.Marshal(notify.SlackBlocks(notify.Message{EventType: notify.GrantChanged, Title: "x", Fields: many}))
	if err := json.Unmarshal(raw, &blocks); err != nil || len(blocks) != 4 || len(blocks[1].Fields) != 10 || len(blocks[2].Fields) != 2 {
		t.Errorf("12 fields: %s", raw)
	}
}

func TestEveryEventHasATone(t *testing.T) {
	for _, e := range []string{notify.RestoreTestSucceeded, notify.RestoreTestFailed, notify.RestoreTestCleanupFailed,
		notify.RestoreTestCleanupAbandoned, notify.RestoreTestCleanedUp} {
		if !slices.Contains(notify.Catalog, e) || !notify.HasTone(e) {
			t.Errorf("restore test event %s: not in the catalog or without a tone", e)
		}
	}
	for _, e := range notify.Catalog {
		if !notify.HasTone(e) {
			t.Errorf("event %s has no tone in tones (tone.go)", e)
		}
	}
	if notify.ToneOf("no.such.event") != notify.ToneInfo {
		t.Error("an unknown event is not info")
	}
}

func TestSlackSinkNotConfigured(t *testing.T) {
	sink := &notify.SlackSink{KV: newKV(t), Log: quiet}
	err := sink.Send(context.Background(), notify.Channel{SlackChannelID: "C0ABCDEF"}, notify.Message{Title: "x"})
	if !errors.Is(err, notify.ErrSinkNotConfigured) {
		t.Fatalf("empty token ref: %v", err)
	}
	sink = &notify.SlackSink{KV: newKV(t), TokenRef: "kv://local/missing", Log: quiet}
	if err := sink.Send(context.Background(), notify.Channel{SlackChannelID: "C0ABCDEF"}, notify.Message{Title: "x"}); !errors.Is(err, notify.ErrSinkNotConfigured) {
		t.Fatalf("missing secret: %v", err)
	}
}

func TestSlackSinkReResolvesTokenAfterAuthError(t *testing.T) {
	fs := &fakeSlack{reply: func(n int) string {
		if n == 1 {
			return `{"ok":false,"error":"invalid_auth"}`
		}
		return `{"ok":true,"channel":"C0ABCDEF","ts":"1.2"}`
	}}
	srv := httptest.NewServer(fs.handler())
	defer srv.Close()
	kv := newKV(t)
	sink := &notify.SlackSink{KV: kv, TokenRef: "kv://local/slack-bot", APIURL: srv.URL + "/api/", Log: quiet}
	ch := notify.Channel{SlackChannelID: "C0ABCDEF"}
	err := sink.Send(context.Background(), ch, notify.Message{Title: "x", EventType: "test"})
	if err == nil || !strings.Contains(err.Error(), "invalid_auth") || strings.Contains(err.Error(), canaryToken) {
		t.Fatalf("err: %v", err)
	}
	// Rotate the token in Key Vault: the next send must use the new one.
	_ = kv.SetSecret(context.Background(), "local", "slack-bot", []byte("xoxb-rotated"))
	if err := sink.Send(context.Background(), ch, notify.Message{Title: "x", EventType: "test"}); err != nil {
		t.Fatal(err)
	}
	if got := fs.all()[1].Auth; got != "Bearer xoxb-rotated" {
		t.Fatalf("rotated token not used: %q", got)
	}
}

// From the review of #180: a value cannot fake field lines (long values are
// code blocks), a key is redacted before it becomes a label, a label may
// start with any letter, a message keeps under Slack's 50 blocks, and
// lengths are counted as Slack counts them.
func TestSlackLayoutHardening(t *testing.T) {
	type block struct {
		Type     string                  `json:"type"`
		Text     *struct{ Text string }  `json:"text"`
		Fields   []struct{ Text string } `json:"fields"`
		Elements []struct{ Text string } `json:"elements"`
	}
	render := func(m notify.Message) ([]block, string) {
		t.Helper()
		raw, err := json.Marshal(notify.SlackBlocks(m))
		if err != nil {
			t.Fatal(err)
		}
		var bs []block
		if err := json.Unmarshal(raw, &bs); err != nil {
			t.Fatal(err)
		}
		return bs, string(raw)
	}

	bs, raw := render(notify.Message{EventType: notify.RestoreBreakGlass, Title: "x", Fields: map[string]string{
		"justification": "need it\n*Role:*\nreader ```x``` &gt; quote",
		canaryToken:     "v",
		"ölçüm":         "1",
	}})
	if len(bs) != 4 || bs[2].Text == nil ||
		bs[2].Text.Text != "*Justification:*\n```need it\n*Role:*\nreader '''x''' &amp;gt; quote```" {
		t.Errorf("justification: %s", raw)
	}
	if strings.Contains(raw, "CANARY") {
		t.Errorf("a key carried a secret to Slack: %s", raw)
	}
	if len(bs[1].Fields) != 2 || !strings.HasPrefix(bs[1].Fields[1].Text, "*Ölçüm:*") {
		t.Errorf("labels: %s", raw)
	}

	many := map[string]string{}
	for i := range 60 {
		many[fmt.Sprintf("f%02d", i)] = strings.Repeat("long value ", 8)
	}
	bs, raw = render(notify.Message{EventType: notify.GrantChanged, Title: "x", Fields: many})
	if len(bs) != 50 || bs[48].Type != "context" || bs[48].Elements[0].Text != "+13 more fields in Olympos" {
		t.Errorf("60 wide fields: %d blocks, %s", len(bs), raw[len(raw)-300:])
	}

	units := func(s string) int { return len(utf16.Encode([]rune(s))) }
	bs, raw = render(notify.Message{EventType: notify.RestoreBreakGlass, Title: strings.Repeat("😀", 3000),
		Fields: map[string]string{"justification": strings.Repeat("ok 😀 ", 800), "short": strings.Repeat("é", 50)}})
	if units(bs[0].Text.Text) > 3000 || units(bs[2].Text.Text) > 3000 || !strings.HasSuffix(bs[2].Text.Text, "…```") {
		t.Errorf("clipping: title %d, justification %d units: %.200s", units(bs[0].Text.Text), units(bs[2].Text.Text), raw)
	}
}

// restore_test.failed carries its reason across the message, in a code block
// like an error, not in a column of the grid, even when it is short.
func TestFailedEventHasWideReason(t *testing.T) {
	raw, _ := json.Marshal(notify.SlackBlocks(notify.Message{EventType: notify.RestoreTestFailed, Title: "x",
		Fields: map[string]string{"cluster": "prod", "reason": "no image"}}))
	var blocks []struct {
		Fields []struct{ Text string } `json:"fields"`
		Text   *struct{ Text string }  `json:"text"`
	}
	if err := json.Unmarshal(raw, &blocks); err != nil {
		t.Fatal(err)
	}
	wide := false
	for _, b := range blocks {
		for _, f := range b.Fields {
			if strings.Contains(f.Text, "Reason") {
				t.Errorf("reason is in the grid: %s", raw)
			}
		}
		if b.Text != nil && strings.Contains(b.Text.Text, "*Reason:*") && strings.Contains(b.Text.Text, "```no image```") {
			wide = true
		}
	}
	if !wide {
		t.Errorf("reason is not a wide field: %s", raw)
	}
}
