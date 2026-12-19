package reports

import (
	"bytes"
	"fmt"
	htmltemplate "html/template"
	"sort"
	texttemplate "text/template"
	"time"

	"github.com/Warewave-Technology/olympos/internal/email"
)

// The report email (milestone G): the sample's HTML body (inline CSS, no
// script, no remote font or image, templates/email/report.html), its
// plain-text alternative (report.txt) and the PDF. Everything in it comes
// from the snapshot: the period, the scope's cluster count and each area's
// status and line, the same text the report shows. The subject follows
// spec §7: "Olympos · <period> <report name> — <N> areas need action".

var (
	emailHTML = htmltemplate.Must(htmltemplate.New("report.html").ParseFS(templateFS, "templates/email/report.html"))
	emailText = texttemplate.Must(texttemplate.New("report.txt").ParseFS(templateFS, "templates/email/report.txt"))
)

// EmailOptions are what a report email needs besides its snapshot.
type EmailOptions struct {
	To []string
	// Link is the absolute link to the report in Olympos (sign-in
	// required); empty: none.
	Link string
	// PDF is the archived PDF; AttachPDF the definition's choice. Above
	// MaxAttachmentBytes the PDF is left in the archive and the email says
	// so.
	PDF                []byte
	AttachPDF          bool
	MaxAttachmentBytes int64
	ReplyTo            string
	Date               time.Time
	MessageID          string
	// DataSHA256 is the archived report.json's hash, named in the footer.
	DataSHA256 string
	// Test marks a test send (Send test to me): live data, not archived.
	Test bool
}

type emailArea struct {
	Area, Label, Text, Background, Color string
}

type emailView struct {
	Subject, Name, Period, ScopeText, PDFText, Link, SHA, ReplyTo string
	Late, Test                                                    bool
	Areas                                                         []emailArea
}

// statusOrder puts what needs attention first, as the sample does.
var statusOrder = map[Status]int{Act: 0, Watch: 1, OnTrack: 2, NoData: 3}

// statusColours are the print palette's (spec §9): background and text.
var statusColours = map[Status][2]string{
	OnTrack: {"#e3e3a6", "#5f5c0a"}, Watch: {"#f5dba0", "#7a5410"}, Act: {"#f3c1b3", "#7c0e0e"}, NoData: {"#ebdbb2", "#665c54"},
}

// sortedAreas are the snapshot's areas, Act first, each kind in the
// report's order.
func sortedAreas(s *Snapshot) []AreaSummary {
	areas := append([]AreaSummary(nil), s.Summary.Areas...)
	sort.SliceStable(areas, func(i, j int) bool { return statusOrder[areas[i].Status] < statusOrder[areas[j].Status] })
	return areas
}

// Outlook is how many areas need action, or are to watch: "2 areas need
// action", "1 area to watch", "all on track", "no data".
func Outlook(s *Snapshot) string {
	var act, watch, known int
	for _, a := range s.Summary.Areas {
		switch a.Status {
		case Act:
			act++
		case Watch:
			watch++
		}
		if a.Status != NoData {
			known++
		}
	}
	switch {
	case act == 1:
		return "1 area needs action"
	case act > 1:
		return fmt.Sprintf("%d areas need action", act)
	case watch == 1:
		return "1 area to watch"
	case watch > 1:
		return fmt.Sprintf("%d areas to watch", watch)
	case known == 0:
		return "no data"
	}
	return "all on track"
}

// Subject is a report email's subject (spec §7): "Olympos · November 2026
// Monthly executive summary — 2 areas need action".
func Subject(s *Snapshot, test bool) string {
	subject := "Olympos · " + s.Period.Label + " " + s.Report.Name + " — " + Outlook(s)
	if test {
		subject = "[Test] " + subject
	}
	return subject
}

// ScopeText says what a snapshot covers: "all 14 clusters", "the 3
// clusters of team=payments"; with cloud subscriptions (schema 5) "all 14
// clusters and 3 subscriptions", "the 2 clusters and 1 subscription of
// env=prod".
func ScopeText(s *Snapshot) string {
	n := len(s.Scope.Clusters)
	noun := "clusters"
	if n == 1 {
		noun = "cluster"
	}
	subs := ""
	if m := len(s.Scope.Subscriptions); m > 0 {
		subs = " and " + plural(int64(m), "subscription", "subscriptions")
	}
	if s.Scope.Selector == "all" {
		if n == 1 && subs == "" {
			return "the 1 cluster"
		}
		return fmt.Sprintf("all %d %s%s", n, noun, subs)
	}
	return fmt.Sprintf("the %d %s%s of %s", n, noun, subs, s.Scope.Selector)
}

// PDFName is the PDF's file name: olympos-executive-2026-11-01.pdf.
func PDFName(s *Snapshot) string {
	return "olympos-" + string(s.Report.Type) + "-" + s.Period.Start + ".pdf"
}

// shortSHA is a hash as the sample shows it: 3f9a…c21e.
func shortSHA(h string) string {
	if len(h) < 12 {
		return h
	}
	return h[:4] + "…" + h[len(h)-4:]
}

func sizeText(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

// ReportEmail is the email of a snapshot.
func ReportEmail(s *Snapshot, o EmailOptions) (*email.Message, error) {
	v := emailView{Subject: Subject(s, o.Test), Name: s.Report.Name, Period: s.Period.Label, ScopeText: ScopeText(s),
		Link: o.Link, ReplyTo: o.ReplyTo, Late: s.Report.Late && !o.Test, Test: o.Test}
	v.SHA = shortSHA(o.DataSHA256)
	m := &email.Message{To: o.To, Subject: v.Subject, Date: o.Date, MessageID: o.MessageID}
	archive := ": it is in the Olympos archive (sign-in required)."
	if o.Test {
		archive = "."
	}
	switch size := int64(len(o.PDF)); {
	case !o.AttachPDF || size == 0:
		v.PDFText = "The PDF is not attached" + archive
	case size > o.MaxAttachmentBytes:
		v.PDFText = fmt.Sprintf("The PDF (%s) is larger than this server's attachment limit (%s), so it is not attached",
			sizeText(size), sizeText(o.MaxAttachmentBytes)) + archive
	case o.Test:
		v.PDFText = "The full report is attached."
		m.Attachments = []email.Attachment{{Name: PDFName(s), ContentType: "application/pdf", Data: o.PDF}}
	default:
		v.PDFText = "The full report is attached and archived."
		m.Attachments = []email.Attachment{{Name: PDFName(s), ContentType: "application/pdf", Data: o.PDF}}
	}
	for _, a := range sortedAreas(s) {
		c := statusColours[a.Status]
		v.Areas = append(v.Areas, emailArea{Area: a.Area, Label: a.Status.Label(), Text: a.Text, Background: c[0], Color: c[1]})
	}
	var h, t bytes.Buffer
	if err := emailHTML.Execute(&h, v); err != nil {
		return nil, err
	}
	if err := emailText.Execute(&t, v); err != nil {
		return nil, err
	}
	m.HTML, m.Text = h.String(), t.String()
	return m, nil
}
