package reports

import (
	"strings"

	"github.com/slack-go/slack"

	"github.com/Warewave-Technology/olympos/internal/secrets"
)

// The Slack post (spec §7.2): summary blocks, the area, its status and one
// line each, posted with the archived PDF. Like the email, it holds only
// what the snapshot holds. No actions, buttons or accessories.

var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// slackText escapes a value for mrkdwn and scrubs secret shapes, as the
// notification sink does.
func slackText(s string) string { return slackEscaper.Replace(secrets.RedactString(s)) }

func plainText(s string, max int) *slack.TextBlockObject {
	s = secrets.RedactString(s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max-1]) + "…"
	}
	return slack.NewTextBlockObject(slack.PlainTextType, s, false, false)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// SlackBlocks are a snapshot's summary blocks. link is the absolute link
// to the report in Olympos (sign-in required); empty: none.
func SlackBlocks(s *Snapshot, link string) []slack.Block {
	blocks := []slack.Block{
		slack.NewHeaderBlock(plainText("Olympos · "+s.Period.Label+" · "+s.Report.Name, 150)),
		slack.NewSectionBlock(slack.NewTextBlockObject(slack.MarkdownType,
			"*"+slackText(capitalize(Outlook(s)))+"* · "+slackText(ScopeText(s)), false, false), nil, nil),
	}
	for _, a := range sortedAreas(s) {
		blocks = append(blocks, slack.NewSectionBlock(slack.NewTextBlockObject(slack.MarkdownType,
			"*"+slackText(a.Area)+"* · "+slackText(a.Status.Label())+"\n"+slackText(a.Text), false, false), nil, nil))
	}
	foot := "Signed snapshot, in the Olympos archive. The PDF is attached."
	if s.Report.Late {
		foot = "Made late: Olympos was not running when it was due. " + foot
	}
	if strings.HasPrefix(link, "https://") || strings.HasPrefix(link, "http://") {
		foot += " <" + strings.NewReplacer("|", "%7C", ">", "%3E", "<", "%3C").Replace(link) + "|Open in Olympos> (sign-in required)"
	}
	return append(blocks, slack.NewContextBlock("", slack.NewTextBlockObject(slack.MarkdownType, foot, false, false)))
}
