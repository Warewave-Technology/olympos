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
	blocks, att := SlackMessage(m)
	_, _, err = c.PostMessageContext(ctx, ch.SlackChannelID,
		slack.MsgOptionText(slackTones[m.tone()].emoji+" "+esc(m.Title), false),
		slack.MsgOptionBlocks(blocks...),
		slack.MsgOptionAttachments(att),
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

// slackTones are what a message's tone looks like in Slack: an emoji before
// its title, also in the notification's text, and the color of the bar
// beside its details (Slack's own red, yellow, green and blue).
var slackTones = map[Tone]struct{ emoji, color string }{
	ToneFailure: {":red_circle:", "#E01E5A"},
	ToneWarning: {":warning:", "#ECB22E"},
	ToneSuccess: {":white_check_mark:", "#2EB67D"},
	ToneInfo:    {":information_source:", "#36C5F0"},
}

// SlackMessage renders a message: a section with the tone's emoji and the
// title, then an attachment in the tone's color with an optional context of
// the fields and a context with the link. No actions blocks, no buttons, no
// accessories.
func SlackMessage(m Message) ([]slack.Block, slack.Attachment) {
	tone := slackTones[m.tone()]
	blocks := []slack.Block{
		slack.NewSectionBlock(slack.NewTextBlockObject(slack.MarkdownType, tone.emoji+" *"+esc(m.Title)+"*", false, false), nil, nil),
	}
	var details []slack.Block
	if len(m.Fields) > 0 {
		keys := make([]string, 0, len(m.Fields))
		for k := range m.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var els []slack.MixedElement
		for i, k := range keys {
			if i == 10 { // context blocks allow at most 10 elements
				break
			}
			els = append(els, slack.NewTextBlockObject(slack.MarkdownType, "*"+esc(k)+":* "+esc(m.Fields[k]), false, false))
		}
		details = append(details, slack.NewContextBlock("", els...))
	}
	foot := "`" + esc(m.EventType) + "`"
	if m.Link != "" && (strings.HasPrefix(m.Link, "https://") || strings.HasPrefix(m.Link, "http://")) {
		foot = "<" + linkEscaper.Replace(secrets.RedactString(m.Link)) + "|Open in Olympos> · " + foot
	}
	details = append(details, slack.NewContextBlock("", slack.NewTextBlockObject(slack.MarkdownType, foot, false, false)))
	return blocks, slack.Attachment{Color: tone.color, Blocks: slack.Blocks{BlockSet: details}}
}
