package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/slack-go/slack"

	"github.com/Warewave-Technology/olympos/internal/secrets"
)

// SlackSink posts Block Kit messages with chat.postMessage (bot token with
// chat:write), and report PDFs with PostFile (files:write). The token is a
// Key Vault reference resolved at first use and
// cached in memory only; it is dropped and re-resolved after an auth error
// so rotation in Key Vault takes effect without a restart.
//
// Messages are short, link to the object, carry the idempotency key in the
// message metadata and never contain interactive elements.
type SlackSink struct {
	KV       secrets.KeyVault
	TokenRef string // kv://<vault>/<secret>
	APIURL   string // tests only; default https://slack.com/api/
	HTTP     *http.Client
	Log      *slog.Logger

	mu       sync.Mutex
	client   *slack.Client
	warnOnce sync.Once
}

func (s *SlackSink) log() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

func (s *SlackSink) notConfigured(reason string) error {
	s.warnOnce.Do(func() {
		s.log().Warn("slack notifications are not configured; events stay pending until a bot token is available", "reason", reason)
	})
	return fmt.Errorf("slack bot token not configured (%s): %w", reason, ErrSinkNotConfigured)
}

func (s *SlackSink) getClient(ctx context.Context) (*slack.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		return s.client, nil
	}
	if s.TokenRef == "" {
		return nil, s.notConfigured("slack.botTokenRef is empty")
	}
	b, err := secrets.Resolve(ctx, s.KV, s.TokenRef)
	if errors.Is(err, secrets.ErrSecretNotFound) {
		return nil, s.notConfigured("key vault secret not found")
	}
	if err != nil {
		return nil, fmt.Errorf("resolve slack bot token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	secrets.Zero(b)
	if token == "" {
		return nil, s.notConfigured("key vault secret is empty")
	}
	opts := []slack.Option{}
	if s.APIURL != "" {
		u := s.APIURL
		if !strings.HasSuffix(u, "/") {
			u += "/"
		}
		opts = append(opts, slack.OptionAPIURL(u))
	}
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	opts = append(opts, slack.OptionHTTPClient(hc))
	s.client = slack.New(token, opts...)
	return s.client, nil
}

func (s *SlackSink) dropClient() {
	s.mu.Lock()
	s.client = nil
	s.mu.Unlock()
}

// Send implements Sink.
func (s *SlackSink) Send(ctx context.Context, ch Channel, m Message) error {
	if ch.SlackChannelID == "" {
		return errors.New("channel has no slack_channel_id")
	}
	c, err := s.getClient(ctx)
	if err != nil {
		return err
	}
	_, _, err = c.PostMessageContext(ctx, ch.SlackChannelID,
		slack.MsgOptionText(slackEmoji[m.tone()]+" "+esc(m.Title), false),
		slack.MsgOptionBlocks(SlackBlocks(m)...),
		slack.MsgOptionMetadata(slackMetadata(m)),
		slack.MsgOptionDisableLinkUnfurl(),
		slack.MsgOptionDisableMediaUnfurl(),
	)
	return s.slackError(err)
}

// slackError names a Slack API error; an auth error drops the client so
// that the token is resolved again.
func (s *SlackSink) slackError(err error) error {
	if err == nil {
		return nil
	}
	var se slack.SlackErrorResponse
	if errors.As(err, &se) {
		switch se.Err {
		case "invalid_auth", "token_revoked", "token_expired", "account_inactive", "not_authed":
			s.dropClient()
		}
		return fmt.Errorf("slack: %s", se.Err)
	}
	return fmt.Errorf("slack: %s", secrets.RedactString(err.Error()))
}

// PostFile shares a file in a channel with blocks as its message, in one
// files.uploadV2 upload (files.getUploadURLExternal, the upload, then
// files.completeUploadExternal): the bot needs the files:write scope, and
// to be in the channel. alt is the file's alternative text.
func (s *SlackSink) PostFile(ctx context.Context, slackChannelID, alt string, blocks []slack.Block, filename string, data []byte) error {
	if !SlackChannelID(slackChannelID) {
		return errors.New("not a Slack channel ID")
	}
	c, err := s.getClient(ctx)
	if err != nil {
		return err
	}
	_, err = c.UploadFileContext(ctx, slack.UploadFileParameters{
		Channel:  slackChannelID,
		Filename: filename,
		Title:    filename,
		FileSize: len(data),
		Reader:   bytes.NewReader(data),
		Blocks:   slack.Blocks{BlockSet: blocks},
		AltTxt:   secrets.RedactString(alt),
	})
	return s.slackError(err)
}

func slackMetadata(m Message) slack.SlackMetadata {
	return slack.SlackMetadata{
		EventType: "olympos_" + strings.NewReplacer(".", "_", "-", "_").Replace(m.EventType),
		EventPayload: map[string]any{
			"idempotency_key": m.Key,
			"event_type":      m.EventType,
		},
	}
}

var mrkdwnEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func esc(s string) string { return mrkdwnEscaper.Replace(secrets.RedactString(s)) }

// linkEscaper keeps a link inside its <url|label>: Slack's own escaping of
// & and percent-encoding of the characters that would end the link early.
var linkEscaper = strings.NewReplacer("&", "&amp;", "|", "%7C", ">", "%3E", "<", "%3C")

// slackEmoji is a message's tone in Slack: the emoji before its title, also
// in the notification's text.
var slackEmoji = map[Tone]string{
	ToneFailure: ":red_circle:",
	ToneWarning: ":warning:",
	ToneSuccess: ":white_check_mark:",
	ToneInfo:    ":information_source:",
}

// Slack's limits: a section holds at most 10 fields, a field at most 2,000
// characters and a section's text at most 3,000.
const (
	slackFieldsPerSection = 10
	slackFieldChars       = 1900
	slackTextChars        = 2900
)

// slackFirst are the fields shown first, in this order; the others follow
// by name.
var slackFirst = []string{"cluster", "target", "service", "vault", "node", "username", "principal", "role", "scope", "trigger"}

// slackWide are fields shown across the message, under the grid of the
// others: free text that would not fit a column. A value over 60
// characters is shown so too.
var slackWide = map[string]bool{"error": true, "reason": true, "cause": true, "missing": true, "justification": true}

// SlackBlocks renders a message: a section with the tone's emoji and the
// title; the fields as a grid of two columns (label above value), with long
// ones across the message; and a context with the link, the event type and
// the time. No actions blocks, no buttons, no accessories.
func SlackBlocks(m Message) []slack.Block {
	md := func(s string) *slack.TextBlockObject {
		return slack.NewTextBlockObject(slack.MarkdownType, s, false, false)
	}
	blocks := []slack.Block{slack.NewSectionBlock(md(slackEmoji[m.tone()]+" *"+esc(m.Title)+"*"), nil, nil)}

	keys := make([]string, 0, len(m.Fields))
	for k := range m.Fields {
		keys = append(keys, k)
	}
	rank := func(k string) int {
		for i, f := range slackFirst {
			if strings.EqualFold(k, f) {
				return i
			}
		}
		return len(slackFirst)
	}
	sort.Slice(keys, func(i, j int) bool {
		if ri, rj := rank(keys[i]), rank(keys[j]); ri != rj {
			return ri < rj
		}
		return strings.ToLower(keys[i]) < strings.ToLower(keys[j])
	})
	var grid []*slack.TextBlockObject
	var wide []slack.Block
	for _, k := range keys {
		v := slackValue(m.Fields[k])
		if slackWide[strings.ToLower(k)] || len(v) > 60 || strings.Contains(v, "\n") {
			wide = append(wide, slack.NewSectionBlock(md(clipRunes("*"+esc(slackLabel(k))+":*\n"+esc(v), slackTextChars)), nil, nil))
			continue
		}
		grid = append(grid, md(clipRunes("*"+esc(slackLabel(k))+":*\n"+esc(v), slackFieldChars)))
	}
	for len(grid) > 0 {
		n := min(len(grid), slackFieldsPerSection)
		blocks = append(blocks, slack.NewSectionBlock(nil, grid[:n], nil))
		grid = grid[n:]
	}
	blocks = append(blocks, wide...)

	var foot []string
	if m.Link != "" && (strings.HasPrefix(m.Link, "https://") || strings.HasPrefix(m.Link, "http://")) {
		foot = append(foot, "<"+linkEscaper.Replace(secrets.RedactString(m.Link))+"|Open in Olympos>")
	}
	foot = append(foot, "`"+esc(m.EventType)+"`")
	if !m.CreatedAt.IsZero() {
		foot = append(foot, m.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	return append(blocks, slack.NewContextBlock("", md(strings.Join(foot, " · "))))
}

// slackLabel turns a field's key into its label: next_attempt is "Next
// attempt", Cluster stays "Cluster".
func slackLabel(k string) string {
	k = strings.ReplaceAll(k, "_", " ")
	if k == "" {
		return k
	}
	return strings.ToUpper(k[:1]) + k[1:]
}

// slackValue shows an RFC 3339 time as "2006-01-02 15:04:05 UTC", like the
// footer; any other value as it is.
func slackValue(v string) string {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	return v
}

// clipRunes cuts s to at most n runes, ending it with an ellipsis.
func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
