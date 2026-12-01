//go:build e2e

// TestM13ScheduledReports lives in mzz_…: go test runs the tests in file-name
// order, so it runs last, on what every other milestone left in the lab
// (backups, restores, CVEs, runtime incidents, change requests and their
// canaries).

package e2e

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/inventory"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/testutil/pdftext"
)

// The lab's mail server and Slack (test/e2e/manifests/reports.yaml).
const (
	reportDomain   = "olympos-lab.test"
	labSMTPUser    = "olympos"
	labSMTPPass    = "CANARY-lab-smtp-password"
	reportsSlackID = "C0LABREPORTS"
	// otherCluster is a cluster of another team (team=data), outside the
	// report-admin's scope (team=platform): its name must not reach that
	// report.
	otherCluster = "analytics-eu"
	minioRoot    = "lab-root:lab-root-password"
	minioWriter  = "olympos-backup:lab-backup-secret-key"
)

// svcRaw calls a lab Service in the olympos namespace through the API
// server's service proxy (no port-forward): Mailpit's API and what
// fake-slack recorded. svc is name:port.
func svcRaw(t *testing.T, method, svc, path string) []byte {
	t.Helper()
	verb := map[string]string{"GET": "get", "DELETE": "delete"}[method]
	cmd := exec.Command("kubectl", verb, "--raw", "/api/v1/namespaces/olympos/services/"+svc+"/proxy"+path)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig(t))
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s%s: %v: %s", method, svc, path, err, stderr.String())
	}
	return out.Bytes()
}

func svcJSON(t *testing.T, svc, path string, out any) {
	t.Helper()
	if raw := svcRaw(t, "GET", svc, path); json.Unmarshal(raw, out) != nil {
		t.Fatalf("%s%s: not JSON: %.300s", svc, path, raw)
	}
}

// mcRun runs one mc command against the lab's MinIO in a pod, as the
// user:key given, and returns its output. files are mounted at /in.
func mcRun(t *testing.T, creds string, files map[string][]byte, args ...string) string {
	t.Helper()
	const pod = "m13-mc"
	_, _ = runOK(t, "kubectl", "-n", "olympos", "delete", "pod", pod, "--ignore-not-found", "--now")
	_, _ = runOK(t, "kubectl", "-n", "olympos", "delete", "configmap", pod, "--ignore-not-found")
	ctr := map[string]any{"name": "mc", "image": "cgr.dev/chainguard/minio-client:latest", "imagePullPolicy": "IfNotPresent", "args": args,
		"env": []map[string]string{{"name": "MC_HOST_u", "value": "http://" + creds + "@minio.olympos.svc:9000"}}}
	spec := map[string]any{"restartPolicy": "Never", "containers": []any{ctr}}
	if len(files) > 0 {
		dir := t.TempDir()
		cm := []string{"-n", "olympos", "create", "configmap", pod}
		for name, b := range files {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
			cm = append(cm, "--from-file="+name+"="+p)
		}
		run(t, "kubectl", cm...)
		ctr["volumeMounts"] = []map[string]any{{"name": "in", "mountPath": "/in", "readOnly": true}}
		spec["volumes"] = []map[string]any{{"name": "in", "configMap": map[string]string{"name": pod}}}
	}
	b, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]string{"name": pod, "namespace": "olympos"}, "spec": spec})
	applyStdin(t, string(b))
	defer func() {
		_, _ = runOK(t, "kubectl", "-n", "olympos", "delete", "pod", pod, "--now")
		_, _ = runOK(t, "kubectl", "-n", "olympos", "delete", "configmap", pod, "--ignore-not-found")
	}()
	phase := ""
	eventually(t, 2*time.Minute, "mc "+strings.Join(args, " "), func() (bool, string) {
		phase = strings.TrimSpace(run(t, "kubectl", "-n", "olympos", "get", "pod", pod, "-o", "jsonpath={.status.phase}"))
		return phase == "Succeeded" || phase == "Failed", phase
	})
	out := run(t, "kubectl", "-n", "olympos", "logs", pod)
	if phase != "Succeeded" {
		t.Fatalf("mc %s: %s", strings.Join(args, " "), out)
	}
	return out
}

// mcCat reads an object of the locked bucket as MinIO root.
func mcCat(t *testing.T, key string) []byte {
	t.Helper()
	return []byte(mcRun(t, minioRoot, nil, "cat", "u/"+lockedBucket+"/"+key))
}

// reportAdmin signs a person in once (creating the principal), grants them
// report-admin over scope and returns their session.
func reportAdmin(t *testing.T, admin *client, name, scope string) *client {
	t.Helper()
	oid := uuid.NewSHA1(uuid.NameSpaceOID, []byte("olympos-e2e-"+name)).String()
	if r, err := http.Get(baseURL() + "/auth/dev-login?oid=" + oid + "&name=" + strings.ReplaceAll(name, " ", "%20")); err == nil {
		r.Body.Close()
	}
	if code, raw := admin.do("POST", "/grants", map[string]any{"object_id": oid, "roles": []string{"report-admin"}, "scope": scope}, nil); code != 201 {
		t.Logf("grant %s: %d %s", name, code, raw)
	}
	return login(t, oid, name)
}

// rawGet is a GET whose body and headers the test reads as they are.
func (c *client) rawGet(path string) (int, http.Header, []byte) {
	c.t.Helper()
	req, _ := http.NewRequest("GET", baseURL()+"/api/v1"+path, nil)
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, b
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// noLeak fails when b holds a canary of the lab (every one has CANARY in
// it: the target credentials, Vault values, runtime command lines, the
// SMTP password, the Slack token) or one of the names given.
func noLeak(t *testing.T, what string, b []byte, names ...string) {
	t.Helper()
	for _, s := range append([]string{"CANARY"}, names...) {
		if i := bytes.Index(b, []byte(s)); i >= 0 {
			t.Errorf("%s holds %q: …%s…", what, s, b[max(0, i-60):min(len(b), i+60)])
		}
	}
}

// labEmail: Settings › Email on the lab's Mailpit, STARTTLS with the lab
// CA and a password, checked with Send test. The failure paths first: a
// certificate that does not verify (no private CA) and a wrong password
// send nothing.
func labEmail(t *testing.T, admin *client) {
	t.Helper()
	ca, err := os.ReadFile(filepath.Join(work(), "lab-ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	put := func(caPEM, password string) {
		admin.must("PUT", "/settings/email", map[string]any{
			"host": "mailpit.olympos.svc", "port": 587, "encryption": "starttls", "auth": "password",
			"username": labSMTPUser, "password": password, "from_name": "Olympos Lab", "from_address": "olympos@" + reportDomain,
			"reply_to": "platform@" + reportDomain, "allowed_domains": []string{reportDomain}, "ca_pem": caPEM,
			"max_attachment_bytes": 10 << 20,
		}, nil, 200)
	}
	test := func() email.TestResult {
		var res email.TestResult
		admin.must("POST", "/settings/email/test", map[string]string{"to": "lab-admin@" + reportDomain}, &res, 200)
		return res
	}
	put("", labSMTPPass)
	if res := test(); res.OK || !strings.Contains(strings.ToLower(res.Error), "certificate") {
		t.Fatalf("Send test without the lab CA: %+v, want a certificate error", res)
	}
	put(string(ca), "not-the-password")
	if res := test(); res.OK || res.Code != 535 {
		t.Fatalf("Send test with a wrong password: %+v, want 535", res)
	}
	put(string(ca), labSMTPPass)
	if res := test(); !res.OK || res.Code != 250 {
		t.Fatalf("Send test: %+v", res)
	}
	var st struct {
		PasswordSet bool `json:"password_set"`
	}
	code, raw := admin.do("GET", "/settings/email", nil, &st)
	if code != 200 || !st.PasswordSet || strings.Contains(raw, labSMTPPass) {
		t.Fatalf("Settings › Email: %d %s", code, raw)
	}
}

// slackChannel is the notification channel reports post to: fake-slack's
// channel, since the lab's slack.apiURL is fake-slack. An admin marks it as
// one that may carry reports (Settings › Notifications); no channel does
// until then.
func slackChannel(t *testing.T, admin *client) string {
	t.Helper()
	var list struct {
		Items []struct {
			ID, Name, SlackChannelID string
			Reports                  bool
		}
	}
	admin.must("GET", "/notifications/channels", nil, &list, 200)
	for _, c := range list.Items {
		if c.Name == "lab-reports" {
			if !c.Reports {
				admin.must("PATCH", "/notifications/channels/"+c.ID, map[string]any{"reports": true}, nil, 200)
			}
			return c.ID
		}
	}
	var c struct{ ID string }
	admin.must("POST", "/notifications/channels", map[string]any{"name": "lab-reports", "slack_channel_id": reportsSlackID, "reports": true}, &c, 201)
	return c.ID
}

// clusterNamed returns the cluster's ID, creating it (not enrolled) with
// labels when it is not there.
func clusterNamed(t *testing.T, admin *client, name string, labels map[string]string) string {
	t.Helper()
	var list struct{ Items []inventory.Cluster }
	admin.must("GET", "/clusters", nil, &list, 200)
	for _, c := range list.Items {
		if c.Name == name && c.Status != "revoked" {
			return c.ID.String()
		}
	}
	var created inventory.InstallResponse
	admin.must("POST", "/clusters", map[string]any{"name": name, "labels": labels}, &created, 201)
	return created.Cluster.ID.String()
}

// freshRollup gives the reports a history. The lab's is all from today, and
// the rollup counts only the days that are over; an upgrade to v0.6 starts
// the same way. Its first pass, at leadership, takes the state of the day
// just ended (backup targets, CVEs, scenarios, access, platform) from what
// the tables hold now. So the test empties the rollup, restarts the server
// and returns the period of a monthly report shortened to the days that are
// ready: the month up to the day just rolled up.
func freshRollup(t *testing.T) (first, last time.Time) {
	t.Helper()
	labPsql(t, "TRUNCATE metrics_daily, metrics_rollups")
	run(t, "kubectl", "-n", "olympos", "rollout", "restart", "deploy/olympos")
	run(t, "kubectl", "-n", "olympos", "rollout", "status", "deploy/olympos", "--timeout=180s")
	// The sessions' kept-alive connections went to the old pod, and the
	// lab's NodePort can take a few minutes to reach the new one.
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	fresh := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	eventually(t, 5*time.Minute, "server healthz", func() (bool, string) {
		r, err := fresh.Get(baseURL() + "/healthz")
		if err != nil {
			return false, err.Error()
		}
		r.Body.Close()
		return r.StatusCode == 200, r.Status
	})
	now := time.Now().UTC()
	last = reports.Day(now.Add(-reports.Settle)).AddDate(0, 0, -1)
	eventually(t, 3*time.Minute, "the rollup's first pass", func() (bool, string) {
		n := labPsql(t, fmt.Sprintf(`SELECT count(*) FROM metrics_rollups WHERE day = '%s'`, last.Format(time.DateOnly)))
		return n != "0", n + " sources rolled " + last.Format(time.DateOnly)
	})
	// A run waits until its last day has been rolled up for an hour
	// (reports.ReadyAt): before 01:30 UTC, that day is not the one just
	// rolled, and the period has no state snapshot.
	if now.Before(last.AddDate(0, 0, 1).Add(reports.DataReady)) {
		last = last.AddDate(0, 0, -1)
		t.Logf("before %s the last day rolled up is not ready: the report ends on %s and shows no state facts",
			reports.DataReady, last.Format(time.DateOnly))
	}
	return time.Date(last.Year(), last.Month(), 1, 0, 0, 0, 0, time.UTC), last
}

// queueRun queues a run of def for [first, last] due now, as the scheduler
// does at a send time (the cadence's periods are reports.Schedule's, unit
// tested): its next pass, within a minute, collects the snapshot, archives
// the report and queues its delivery.
func queueRun(t *testing.T, def string, first, last time.Time) string {
	t.Helper()
	return labPsql(t, fmt.Sprintf(`WITH r AS (INSERT INTO report_runs (definition_id, period_start, period_end, send_at, late)
		VALUES ('%s', '%s', '%s', now(), false) RETURNING id) SELECT id FROM r`, def, first.Format(time.DateOnly), last.Format(time.DateOnly)))
}

// waitSent waits until the run is generated, archived and sent.
func waitSent(t *testing.T, c *client, id string) reports.RunView {
	t.Helper()
	var v reports.RunView
	eventually(t, 5*time.Minute, "report run "+id+" archived and sent", func() (bool, string) {
		c.must("GET", "/reports/runs/"+id, nil, &v, 200)
		if v.Status == "failed" || v.ArchiveStatus == "failed" {
			t.Fatalf("report run %s: %s, archive %s: %s %s", id, v.Status, v.ArchiveStatus, v.Error, v.ArchiveError)
		}
		return v.Status == "sent" && v.ArchiveStatus == "archived" && v.Delivery == "done",
			fmt.Sprintf("status %s, archive %s (%s), delivery %s %v", v.Status, v.ArchiveStatus, v.ArchiveError, v.Delivery, v.DeliveryCounts)
	})
	return v
}

// archived is a report as the archive, the view and the PDF endpoint give it.
type archived struct {
	run      reports.RunView
	dir      string // the archive directory in the locked bucket
	json     []byte // report.json
	snap     reports.Snapshot
	html     []byte
	pdf      []byte
	pdfText  []byte
	pdfName  string
	manifest reports.Manifest
}

// checkArchive checks a sent run's archive on the Object Lock bucket: four
// objects, each locked in compliance mode for the report tier (7 years from
// the generation); the view and the PDF verified, the PDF from the pinned
// Typst and the one the signed manifest names.
func checkArchive(t *testing.T, c *client, v reports.RunView, wantTypst string) archived {
	t.Helper()
	a := archived{run: v, dir: reports.ArchivePath("olympos", v.DefinitionID, v.PeriodStart, v.PeriodEnd)}
	if !v.PDF || !v.ArchiveLocked || v.ArchiveLockUntil == nil || v.GeneratedAt == nil || v.ArchiveDestinationName != "lab-minio-locked" {
		t.Fatalf("run %s: %+v", v.ID, v)
	}
	tier := v.GeneratedAt.AddDate(7, 0, 0)
	if d := v.ArchiveLockUntil.Sub(tier); d < -24*time.Hour || d > 24*time.Hour {
		t.Errorf("run %s locked until %s, want 7 years from %s", v.ID, v.ArchiveLockUntil, v.GeneratedAt)
	}
	locks := objectLocks(t, a.dir)
	for _, o := range []string{reports.ObjectReport, reports.ObjectPDF, reports.ObjectManifest, reports.ObjectSignature} {
		l, ok := locks[a.dir+o]
		if !ok {
			t.Errorf("%s%s: not in the archive (%v)", a.dir, o, locks)
			continue
		}
		if l.Mode != "COMPLIANCE" || l.Until.Sub(*v.ArchiveLockUntil).Abs() > time.Second {
			t.Errorf("%s%s: locked %q until %s, want COMPLIANCE until %s", a.dir, o, l.Mode, l.Until, v.ArchiveLockUntil)
		}
	}
	code, h, html := c.rawGet("/reports/runs/" + v.ID.String() + "/view")
	if code != 200 || !strings.HasPrefix(h.Get("X-Olympos-Report-Signed-By"), "olympos-report-signing/") ||
		h.Get("X-Olympos-Report-Data-Sha256") != v.DataSHA256 || !strings.Contains(h.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("view of %s: %d %v %.300s", v.ID, code, h, html)
	}
	a.html = html
	code, h, pdf := c.rawGet("/reports/runs/" + v.ID.String() + "/pdf")
	if code != 200 || !bytes.HasPrefix(pdf, []byte("%PDF-")) || sha256Hex(pdf) != h.Get("X-Olympos-Report-Pdf-Sha256") {
		t.Fatalf("PDF of %s: %d %v %.100q", v.ID, code, h, pdf)
	}
	if !bytes.Contains(pdf, []byte("Typst "+wantTypst)) {
		t.Errorf("PDF of %s: not made by Typst %s", v.ID, wantTypst)
	}
	pages, err := pdftext.Pages(pdf)
	if err != nil || len(pages) == 0 {
		t.Fatalf("PDF of %s: %d pages, %v", v.ID, len(pages), err)
	}
	a.pdf, a.pdfText = pdf, []byte(strings.Join(pages, "\n"))
	a.json = mcCat(t, a.dir+reports.ObjectReport)
	if sha256Hex(a.json) != v.DataSHA256 || json.Unmarshal(a.json, &a.snap) != nil {
		t.Fatalf("%s%s: SHA-256 %s, run %s", a.dir, reports.ObjectReport, sha256Hex(a.json), v.DataSHA256)
	}
	if err := json.Unmarshal(mcCat(t, a.dir+reports.ObjectManifest), &a.manifest); err != nil || a.manifest.PDFSHA256 != sha256Hex(pdf) ||
		a.manifest.RunID != v.ID.String() {
		t.Fatalf("%s%s: %+v, %v", a.dir, reports.ObjectManifest, a.manifest, err)
	}
	a.pdfName = "olympos-" + string(a.snap.Report.Type) + "-" + a.snap.Period.Start + ".pdf"
	return a
}

// mailpitMessage is a message as Mailpit's API gives it.
type mailpitMessage struct {
	ID      string
	Subject string
	From    struct{ Address string }
	To      []struct{ Address string }
	Text    string
	HTML    string
	// Attachments are the message's attached parts.
	Attachments []struct {
		PartID, FileName, ContentType string
	}
}

// checkEmail finds the report's email in Mailpit and checks it: the
// subject, the recipients, the headers, the body's hash and the attached
// PDF, the archived one. It returns the raw message.
func checkEmail(t *testing.T, a archived, recipients []string) []byte {
	t.Helper()
	prefix := "Olympos · " + a.snap.Period.Label + " " + a.snap.Report.Name + " — "
	var m mailpitMessage
	eventually(t, time.Minute, "the email of "+a.snap.Report.Name, func() (bool, string) {
		var list struct {
			Messages []struct{ ID, Subject string }
		}
		svcJSON(t, "mailpit:8025", "/api/v1/messages", &list)
		var subjects []string
		for _, l := range list.Messages {
			if strings.HasPrefix(l.Subject, prefix) {
				svcJSON(t, "mailpit:8025", "/api/v1/message/"+l.ID, &m)
				return true, ""
			}
			subjects = append(subjects, l.Subject)
		}
		return false, strings.Join(subjects, " | ")
	})
	var to []string
	for _, r := range m.To {
		to = append(to, r.Address)
	}
	slices.Sort(to)
	if want := slices.Sorted(slices.Values(recipients)); !slices.Equal(to, want) || m.From.Address != "olympos@"+reportDomain {
		t.Errorf("email %q: from %s to %v, want to %v", m.Subject, m.From.Address, to, want)
	}
	// The body names the hash as the sample does: 3f9a…c21e.
	if sha := a.run.DataSHA256[:4] + "…" + a.run.DataSHA256[len(a.run.DataSHA256)-4:]; !strings.Contains(m.HTML, sha) || !strings.Contains(m.Text, sha) {
		t.Errorf("email %q: the data hash %s is not in the body", m.Subject, sha)
	}
	if len(m.Attachments) != 1 || m.Attachments[0].FileName != a.pdfName || m.Attachments[0].ContentType != "application/pdf" {
		t.Fatalf("email %q: attachments %+v, want %s", m.Subject, m.Attachments, a.pdfName)
	}
	if got := svcRaw(t, "GET", "mailpit:8025", "/api/v1/message/"+m.ID+"/part/"+m.Attachments[0].PartID); sha256Hex(got) != sha256Hex(a.pdf) {
		t.Errorf("email %q: the attached PDF is not the archived one", m.Subject)
	}
	var headers map[string][]string
	svcJSON(t, "mailpit:8025", "/api/v1/message/"+m.ID+"/headers", &headers)
	if !slices.Equal(headers["Auto-Submitted"], []string{"auto-generated"}) {
		t.Errorf("email %q: Auto-Submitted %v", m.Subject, headers["Auto-Submitted"])
	}
	return svcRaw(t, "GET", "mailpit:8025", "/api/v1/message/"+m.ID+"/raw")
}

// slackPost is a call fake-slack recorded.
type slackPost struct {
	Method     string            `json:"method"`
	Fields     map[string]string `json:"fields"`
	FileName   string            `json:"file_name"`
	FileSHA256 string            `json:"file_sha256"`
	File       []byte            `json:"file"`
}

// checkSlack finds the report's post in fake-slack: one files.uploadV2
// share in the channel, the summary blocks and the archived PDF. It
// returns the post's fields and the PDF's text.
func checkSlack(t *testing.T, a archived) []byte {
	t.Helper()
	header := "Olympos · " + a.snap.Period.Label + " · " + a.snap.Report.Name
	var found []slackPost
	eventually(t, time.Minute, "the Slack post of "+a.snap.Report.Name, func() (bool, string) {
		var posts []slackPost
		svcJSON(t, "fake-slack:8080", "/posts", &posts)
		found = nil
		for _, p := range posts {
			if p.Method == "files.completeUploadExternal" && strings.Contains(p.Fields["blocks"], header) {
				found = append(found, p)
			}
		}
		return len(found) > 0, fmt.Sprintf("%d posts", len(posts))
	})
	p := found[0]
	if len(found) != 1 || p.Fields["channel_id"] != reportsSlackID || p.FileName != a.pdfName || p.FileSHA256 != sha256Hex(a.pdf) {
		t.Errorf("Slack post of %s: %d posts, channel %s, file %s %s (want %s, the archived PDF)",
			a.snap.Report.Name, len(found), p.Fields["channel_id"], p.FileName, p.FileSHA256, a.pdfName)
	}
	var blocks []map[string]any
	if err := json.Unmarshal([]byte(p.Fields["blocks"]), &blocks); err != nil || len(blocks) < 3 {
		t.Errorf("Slack blocks of %s: %v %s", a.snap.Report.Name, err, p.Fields["blocks"])
	}
	for _, b := range blocks {
		if b["type"] == "actions" || b["accessory"] != nil {
			t.Errorf("Slack post of %s has an interactive element: %v", a.snap.Report.Name, b)
		}
	}
	fields, _ := json.Marshal(p.Fields)
	return fields
}

// TestM13ScheduledReports is milestone H's lab e2e
// (docs/design/scheduled-reports.md): a monthly executive summary over all
// clusters and a backups report of a report-admin scoped to one team, made
// by the scheduler for a shortened period from the lab's data, rendered by
// the pinned Typst, signed and archived to the Object Lock bucket (every
// object locked for the report tier), viewed only once it verifies (a
// changed report.json is refused), emailed through Mailpit with STARTTLS and
// the lab CA, and posted with its PDF to the fake Slack API. No canary of
// the lab reaches the JSON, the HTML, the PDF, the email or the Slack post,
// and the scoped report holds its team's clusters only.
func TestM13ScheduledReports(t *testing.T) {
	if labClusterID == "" {
		t.Skip("needs TestM1EnrollInventoryDiscovery (the enrolled lab cluster)")
	}
	for _, d := range []string{"mailpit", "fake-slack"} {
		run(t, "kubectl", "-n", "olympos", "rollout", "status", "deploy/"+d, "--timeout=120s")
	}
	run(t, "kubectl", "-n", "olympos", "wait", "--for=condition=complete", "job/minio-lock-setup", "--timeout=180s")
	svcRaw(t, "DELETE", "mailpit:8025", "/api/v1/messages")
	svcRaw(t, "DELETE", "fake-slack:8080", "/posts")
	svcRaw(t, "DELETE", "fake-slack:8080", "/fail")
	// No chaos left over from trying the failure paths by hand.
	if out, err := runStdin(t, "{}", "kubectl", "replace", "--raw", "/api/v1/namespaces/olympos/services/mailpit:8025/proxy/api/v1/chaos", "-f", "-"); err != nil {
		t.Fatalf("Mailpit chaos off: %v: %s", err, out)
	}
	admin := login(t, devAdminOID, "Lab Admin")

	// The server runs the Typst that deploy/tools.env pins.
	env, err := os.ReadFile(filepath.Join(root(), "deploy", "tools.env"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^TYPST_VERSION=(\S+)$`).FindSubmatch(env)
	if m == nil {
		t.Fatal("no TYPST_VERSION in deploy/tools.env")
	}
	typst := string(m[1])
	if v := run(t, "kubectl", "-n", "olympos", "exec", "deploy/olympos", "--", "typst", "--version"); !strings.HasPrefix(v, "typst "+typst+" ") {
		t.Fatalf("the server's typst: %q, want %s", v, typst)
	}

	labEmail(t, admin)
	channel := slackChannel(t, admin)
	dest := ensureDestination(t, admin, map[string]any{
		"name": "lab-minio-locked", "kind": "s3", "endpoint_override": "http://minio.olympos.svc:9000", "region": "us-east-1",
		"bucket": lockedBucket, "prefix": "olympos", "path_style": true, "auth": "access_key",
		"access_key_id": "olympos-backup", "secret_key": map[string]any{"source": "stored", "value": "lab-backup-secret-key"},
	})["id"].(string)
	clusterNamed(t, admin, otherCluster, map[string]string{"env": "lab", "team": "data"})
	var clusters struct{ Items []inventory.Cluster }
	admin.must("GET", "/clusters", nil, &clusters, 200)
	var platform []string
	for _, c := range clusters.Items {
		if c.Labels["team"] == "platform" && c.Status != "revoked" {
			platform = append(platform, c.Name)
		}
	}
	slices.Sort(platform)
	if !slices.Contains(platform, "lab") {
		t.Fatalf("the lab cluster is not team=platform: %v", platform)
	}

	// Monthly, sent on a day at least two days away, so that the scheduler
	// makes no run of its own while the test runs.
	definition := func(name, typ, scope, tz string, recipients []string) map[string]any {
		loc, _ := time.LoadLocation(tz)
		return map[string]any{"name": name, "type": typ, "scope_selector": scope, "cadence": "monthly",
			"send_day": (time.Now().In(loc).Day()+1)%28 + 1, "send_time": "06:00", "timezone": tz,
			"thresholds": map[string]any{}, "process_owner": "Platform team", "archive_destination_id": dest,
			"recipients": recipients, "email": true, "attach_pdf": true, "slack_channel_id": channel}
	}
	execTo := []string{"cto@" + reportDomain, "leadership@" + reportDomain}
	backupsTo := []string{"platform-leads@" + reportDomain}

	// A report-admin of team=platform makes reports inside that scope only.
	ra := reportAdmin(t, admin, "Rita Reports", "team=platform")
	for _, sel := range []string{"", "env=lab", "team=data", "team in (platform,data)"} {
		if code, raw := ra.do("POST", "/reports/definitions", definition("Out of scope", "backups", sel, "UTC", backupsTo), nil); code != 403 {
			t.Errorf("report-admin of team=platform saves scope %q: %d %s, want 403", sel, code, raw)
		}
	}
	// Recipients outside the allowed domains are refused when saved.
	if code, raw := admin.do("POST", "/reports/definitions",
		definition("Elsewhere", "executive", "", "UTC", []string{"cfo@example.com"}), nil); code != 422 || !strings.Contains(raw, "recipients") {
		t.Errorf("a recipient outside the allowed domains: %d %s, want 422", code, raw)
	}
	var exec, backups reports.DefinitionView
	admin.must("POST", "/reports/definitions", definition("Monthly executive summary", "executive", "", "Europe/Istanbul", execTo), &exec, 201)
	ra.must("POST", "/reports/definitions", definition("Platform backups", "backups", "team=platform", "UTC", backupsTo), &backups, 201)
	var mine struct{ Items []reports.DefinitionView }
	ra.must("GET", "/reports/definitions", nil, &mine, 200)
	for _, d := range mine.Items {
		if d.ScopeSelector != "team=platform" {
			t.Errorf("the report-admin of team=platform lists %q (scope %q)", d.Name, d.ScopeSelector)
		}
	}
	if code, _ := ra.do("GET", "/reports/definitions/"+exec.ID.String(), nil, nil); code != 404 {
		t.Errorf("the report-admin reads the all-cluster definition: %d, want 404", code)
	}

	first, last := freshRollup(t)
	t.Logf("reports for %s – %s", first.Format(time.DateOnly), last.Format(time.DateOnly))
	execRun, backupsRun := queueRun(t, exec.ID.String(), first, last), queueRun(t, backups.ID.String(), first, last)
	ev, bv := waitSent(t, admin, execRun), waitSent(t, ra, backupsRun)
	for _, v := range []reports.RunView{ev, bv} {
		for _, d := range v.Deliveries {
			if d.Status != "accepted" || (d.Channel == "email" && d.Code != 250) {
				t.Errorf("%s: %s %s %s %d %s", v.DefinitionName, d.Channel, d.Recipient, d.Status, d.Code, d.Detail)
			}
		}
		if n := len(v.Deliveries); n != map[string]int{execRun: len(execTo), backupsRun: len(backupsTo)}[v.ID.String()]+1 {
			t.Errorf("%s: %d deliveries %+v", v.DefinitionName, n, v.Deliveries)
		}
	}

	ea, ba := checkArchive(t, admin, ev, typst), checkArchive(t, ra, bv, typst)
	if ea.snap.Report.Type != "executive" || ba.snap.Report.Type != "backups" || ea.snap.Period.Start != first.Format(time.DateOnly) {
		t.Errorf("snapshots: %s %s %+v", ea.snap.Report.Type, ba.snap.Report.Type, ea.snap.Period)
	}
	execMail, backupsMail := checkEmail(t, ea, execTo), checkEmail(t, ba, backupsTo)
	execSlack, backupsSlack := checkSlack(t, ea), checkSlack(t, ba)

	// Scope: the all-cluster report covers every cluster, the other team's
	// too; the report-admin's covers team=platform only, and the other
	// team's cluster is nowhere in it.
	names := func(s reports.Snapshot) []string {
		var out []string
		for _, c := range s.Scope.Clusters {
			out = append(out, c.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := names(ea.snap); !slices.Contains(got, otherCluster) || !slices.Contains(got, "lab") {
		t.Errorf("executive summary over all clusters covers %v", got)
	}
	if got := names(ba.snap); ba.snap.Scope.Selector != "team=platform" || !slices.Equal(got, platform) {
		t.Errorf("the team=platform report covers %q: %v, want %v", ba.snap.Scope.Selector, got, platform)
	}
	for what, b := range map[string][]byte{"report.json": ba.json, "the view": ba.html, "the PDF": ba.pdfText, "the email": backupsMail, "the Slack post": backupsSlack} {
		noLeak(t, "team=platform backups report: "+what, b, otherCluster)
	}
	for what, b := range map[string][]byte{"report.json": ea.json, "the view": ea.html, "the PDF": ea.pdfText, "the PDF file": ea.pdf, "the email": execMail, "the Slack post": execSlack} {
		noLeak(t, "executive summary: "+what, b)
	}
	if len(ea.snap.Summary.Areas) != 7 {
		t.Errorf("executive summary: %d areas, want all 7", len(ea.snap.Summary.Areas))
	}
	for _, p := range []string{"", "/view", "/pdf"} {
		if code, _, _ := ra.rawGet("/reports/runs/" + execRun + p); code != 404 {
			t.Errorf("the report-admin of team=platform reads the all-cluster run%s: %d, want 404", p, code)
		}
	}

	// A changed report.json is refused: a new version written with the
	// destination's own key (it may write, not delete) is not shown, and
	// report.verification_failed goes out. The locked original stays.
	tampered := bytes.Replace(ea.json, []byte(`"Monthly executive summary"`), []byte(`"Monthly executive summary (edited)"`), 1)
	mcRun(t, minioWriter, map[string][]byte{"report.json": tampered}, "cp", "/in/report.json", "u/"+lockedBucket+"/"+ea.dir+reports.ObjectReport)
	for _, p := range []string{"/view", "/pdf"} {
		if code, _, body := admin.rawGet("/reports/runs/" + execRun + p); code != 409 || !bytes.Contains(body, []byte("does not verify")) {
			t.Errorf("changed report.json, %s: %d %.200s, want 409", p, code, body)
		}
	}
	eventually(t, time.Minute, "report.verification_failed", func() (bool, string) {
		n := labPsql(t, fmt.Sprintf(`SELECT count(*) FROM outbox WHERE event_type = 'report.verification_failed' AND payload->>'run_id' = '%s'`, execRun))
		return n == "1", n
	})
	// Back to the original: the changed version (not locked) goes, as MinIO
	// root, and the report verifies again.
	key := "u/" + lockedBucket + "/" + ea.dir + reports.ObjectReport
	var latest string
	newest := 0
	lines := strings.Split(strings.TrimSpace(mcRun(t, minioRoot, nil, "ls", "--versions", "--json", key)), "\n")
	for _, line := range lines {
		var v struct {
			VersionID string `json:"versionId"`
			Ordinal   int    `json:"versionOrdinal"`
		}
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("mc ls --versions: %v: %q", err, line)
		}
		if v.Ordinal > newest {
			latest, newest = v.VersionID, v.Ordinal
		}
	}
	if len(lines) != 2 || latest == "" {
		t.Fatalf("report.json versions: %q", lines)
	}
	mcRun(t, minioRoot, nil, "rm", "--version-id", latest, key)
	if code, _, body := admin.rawGet("/reports/runs/" + execRun + "/view"); code != 200 || !bytes.Equal(body, ea.html) {
		t.Errorf("the original report.json again: %d", code)
	}
}
