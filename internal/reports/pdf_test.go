package reports

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/Warewave-Technology/olympos/internal/testutil/pdftext"
)

// The PDF tests run the pinned Typst (deploy/tools.env): $OLYMPOS_TYPST, or
// typst on PATH when it is that version, or scripts/fetch-typst.sh into the
// user cache directory, checksum-verified. Without it they skip, but not in
// CI ($CI set), where they fail.

var (
	typstOnce sync.Once
	typstPath string
	typstErr  error
)

func pinnedTypst() (string, error) {
	f, err := os.Open(filepath.Join("..", "..", "deploy", "tools.env"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "TYPST_VERSION="); ok {
			return v, nil
		}
	}
	return "", errors.New("deploy/tools.env: no TYPST_VERSION")
}

func typstVersion(bin string) string {
	out, err := osexec.Command(bin, "--version").Output()
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	if len(f) < 2 {
		return ""
	}
	return f[1]
}

func findTypst() (string, error) {
	want, err := pinnedTypst()
	if err != nil {
		return "", err
	}
	if bin := os.Getenv("OLYMPOS_TYPST"); bin != "" {
		if got := typstVersion(bin); got != want {
			return "", fmt.Errorf("OLYMPOS_TYPST=%s is typst %q, want %s", bin, got, want)
		}
		return bin, nil
	}
	if bin, err := osexec.LookPath("typst"); err == nil && typstVersion(bin) == want {
		return bin, nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cache, "olympos-test", "typst-"+want+"-"+runtime.GOOS+"-"+runtime.GOARCH)
	bin := filepath.Join(dir, "typst")
	if typstVersion(bin) == want {
		return bin, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := osexec.CommandContext(ctx, "bash", filepath.Join("..", "..", "scripts", "fetch-typst.sh"), runtime.GOOS, runtime.GOARCH, dir).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("no typst %s (set OLYMPOS_TYPST, or run scripts/fetch-typst.sh): %v: %s", want, err, out)
	}
	return bin, nil
}

func testPDF(t *testing.T) *PDF {
	t.Helper()
	typstOnce.Do(func() { typstPath, typstErr = findTypst() })
	if typstErr != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(typstErr)
		}
		t.Skip(typstErr)
	}
	return &PDF{Typst: typstPath}
}

func renderPDF(t *testing.T, p *PDF, s *Snapshot) []byte {
	t.Helper()
	b, err := p.RenderPDF(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func textOf(t *testing.T, pdf []byte) []string {
	t.Helper()
	pages, err := pdftext.Pages(pdf)
	if err != nil {
		t.Fatal(err)
	}
	return pages
}

// typed is the sample as a report of one type, as TestRenderDeterministic.
func typed(typ Type) *Snapshot { return sampleOf(typ) }

// The same snapshot gives the same PDF, byte for byte, before and after a
// round trip through its stored JSON; so its text is the same too. The
// creation date is the snapshot's generated_at, not the time of rendering.
func TestPDFDeterministic(t *testing.T) {
	p := testPDF(t)
	for _, typ := range []Type{Executive, Backups, Security, Cloud} {
		t.Run(string(typ), func(t *testing.T) {
			s := typed(typ)
			first := renderPDF(t, p, s)
			data, err := s.Encode()
			if err != nil {
				t.Fatal(err)
			}
			again, err := DecodeSnapshot(data)
			if err != nil {
				t.Fatal(err)
			}
			second := renderPDF(t, p, again)
			if !slices.Equal(textOf(t, first), textOf(t, second)) {
				t.Fatal("the same snapshot rendered to different PDF text")
			}
			if !bytes.Equal(first, second) {
				t.Fatal("the same snapshot rendered to different PDF bytes")
			}
			// generated_at 2026-12-01T08:00:00+03:00.
			for _, want := range []string{"/CreationDate(D:20261201050000Z)", "<xmp:CreateDate>2026-12-01T05:00:00+00:00"} {
				if !bytes.Contains(first, []byte(want)) {
					t.Errorf("PDF lacks %s", want)
				}
			}
			s.Report.GeneratedAt = "2026-12-01T09:00:00+03:00"
			if bytes.Equal(first, renderPDF(t, p, s)) {
				t.Error("a later generated_at gave the same PDF: the creation date is not the snapshot's")
			}
		})
	}
}

var numberRe = regexp.MustCompile(`\d+(?:[.,]\d+)*`)

// squash is s without white space, in lower case: Typst breaks lines where
// HTML does not, and the PDF prints some labels in capitals where the HTML
// uses CSS.
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, s)
}

// htmlText is the visible text of the HTML, one text node per element.
func htmlText(doc string) []string {
	doc = regexp.MustCompile(`(?s)<head>.*?</head>`).ReplaceAllString(doc, "")
	doc = regexp.MustCompile(`(?s)<svg.*?</svg>`).ReplaceAllString(doc, "")
	var out []string
	for _, s := range regexp.MustCompile(`<[^>]*>`).Split(doc, -1) {
		if s = strings.TrimSpace(html.UnescapeString(s)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func numbers(texts []string) []string {
	var out []string
	for _, s := range texts {
		out = append(out, numberRe.FindAllString(s, -1)...)
	}
	slices.Sort(out)
	return out
}

// Decision 10: the HTML and the PDF of a snapshot carry the same numbers
// from the same snapshot fields. Both render render.go's view, so every
// text of the HTML is in the PDF, in the same place (the page of its
// section), and the PDF has no number the HTML does not.
func TestPDFMatchesHTML(t *testing.T) {
	p := testPDF(t)
	for _, typ := range []Type{Executive, Backups, Security, Cloud} {
		t.Run(string(typ), func(t *testing.T) {
			s := typed(typ)
			doc := render(t, s)
			pages := textOf(t, renderPDF(t, p, s))
			htmlPages := strings.Split(doc, `<div class="pg">`)[1:]
			if len(pages) != len(htmlPages) {
				t.Fatalf("PDF has %d pages, the HTML %d: a section did not fit its page", len(pages), len(htmlPages))
			}
			for i, hp := range htmlPages {
				texts := htmlText(hp)
				pdf := squash(pages[i])
				for _, x := range texts {
					if !strings.Contains(pdf, squash(x)) {
						t.Errorf("page %d: the PDF lacks the HTML's %q", i+1, x)
					}
				}
				if h, d := numbers(texts), numbers([]string{pages[i]}); !slices.Equal(h, d) {
					t.Errorf("page %d: numbers differ\nHTML %v\nPDF  %v", i+1, h, d)
				}
			}
			// The numbers come from the snapshot: a changed fact changes both.
			if s.Current.Backups != nil {
				s.Current.Backups.Runs = full(4000, 4212)
				s.Summary = Summarize(s)
				if pdf := squash(strings.Join(textOf(t, renderPDF(t, p, s)), "")); !strings.Contains(pdf, squash("95.0 %")) ||
					!strings.Contains(squash(render(t, s)), squash("95.0 %")) {
					t.Error("a changed backup success rate is not in both the HTML and the PDF")
				}
			}
		})
	}
}

// The backups page of template 4 has the Restore tests section, and keeps
// to one page at its fullest: Needs attention and Restore tests at their
// most rows, each test with a reason and the "more" line under both.
func TestPDFRestoreTests(t *testing.T) {
	p := testPDF(t)
	s := typed(Backups)
	long := "the check failed for billing: 12 tables could not be read or do not ma…"
	s.Current.Backups.RestoreTests = nil
	for i := 0; i < MaxObjects; i++ {
		s.Current.Backups.RestoreTests = append(s.Current.Backups.RestoreTests, RestoreTestFact{
			Job: fmt.Sprintf("billing-replica-%02d-pg · payments-ledger", i), Cluster: "prod-aks-weu-01", Engine: "postgresql",
			Status: "failed", Reason: long, TestedAt: sampleRestoreTests()[0].TestedAt, BackupAge: 47 * time.Hour, CleanupPending: true})
	}
	s.Current.Backups.RestoreTestsTotal = 40
	// Every engine.
	s.Current.Backups.Engines = append(s.Current.Backups.Engines,
		EngineFacts{Engine: "openbao", Targets: 2, Runs: full(60, 60), RestoreTested: full(0, 2)},
		EngineFacts{Engine: "vault", Targets: 4, Runs: full(120, 120), RestoreTested: full(1, 4)})
	s.Summary = Summarize(s)
	doc := render(t, s)
	pages := textOf(t, renderPDF(t, p, s))
	if n := len(strings.Split(doc, `<div class="pg">`)) - 1; len(pages) != n {
		t.Fatalf("PDF has %d pages, the HTML %d: the backups page did not fit", len(pages), n)
	}
	backups := squash(pages[0])
	for _, want := range []string{"Restore tests", "Last test", "Backup age", "Cleanup pending", long,
		fmt.Sprintf("billing-replica-%02d-pg · payments-ledger", MaxRestoreTestRows-1),
		fmt.Sprintf("+ %d more (the report's data lists the first %d).", 40-MaxRestoreTestRows, MaxObjects)} {
		if !strings.Contains(backups, squash(want)) {
			t.Errorf("the backups page lacks %q", want)
		}
	}
	s.Current.Backups.RestoreTests, s.Current.Backups.RestoreTestsTotal = nil, 0
	if !strings.Contains(squash(textOf(t, renderPDF(t, p, s))[0]), squash("No job has restore tests turned on.")) {
		t.Error("without jobs the backups page lacks the empty line")
	}
}

// The cloud pages of template 5 keep to one page each at their fullest:
// every table at its most rows with long names, each with its "more"
// line, in mixed currencies; the executive summary's Cloud page too.
func TestPDFCloud(t *testing.T) {
	p := testPDF(t)
	fullest := func(typ Type) *Snapshot {
		s := typed(typ)
		cf := s.Current.Cloud
		base := cf.Subscriptions[0]
		cf.Subscriptions = nil
		for i := 0; i < MaxObjects; i++ {
			x := base
			x.Name = fmt.Sprintf("contoso-platform-shared-services-prod-%02d", i)
			x.Environment = "Production"
			x.Currency = []string{"EUR", "USD"}[i%2]
			x.Cost, x.PreviousCost, x.Forecast, x.Budget = ptr(1234567.89), ptr(987654.32), ptr(2345678.9), ptr(1999999)
			x.ForecastPct = ptr(117.3 - float64(i))
			cf.Subscriptions = append(cf.Subscriptions, x)
		}
		cf.Currency = ""
		cf.Totals.Subscriptions = 40
		cf.Totals.Cost, cf.Totals.Previous, cf.Totals.Forecast, cf.Totals.Budget, cf.Totals.IdleMonthly = nil, nil, nil, nil, nil
		cf.TopIncreases, cf.Idle = nil, nil
		for i := 0; i < MaxCloudIncreases; i++ {
			cf.TopIncreases = append(cf.TopIncreases, CloudIncreaseFact{Service: "Azure Database for PostgreSQL flexible server",
				Subscription: "contoso-platform-shared-services-prod-01", Currency: "USD", Cost: 1234567.89, Previous: 987654.32, Delta: 246913.57})
		}
		for i := 0; i < MaxObjects; i++ {
			cf.Idle = append(cf.Idle, CloudIdleFact{Subscription: "contoso-platform-shared-services-prod-01",
				Resource: fmt.Sprintf("disk-orphaned-after-migration-of-the-billing-database-%02d", i), Type: "microsoft.compute/disks",
				Rule: "azure.hygiene.unattached_disk", Currency: "USD", Monthly: 12345.67})
		}
		cf.Totals.IdleResources = 60
		s.Summary = Summarize(s)
		return s
	}
	for _, typ := range []Type{Executive, Cloud} {
		s := fullest(typ)
		doc := render(t, s)
		pages := textOf(t, renderPDF(t, p, s))
		if n := len(strings.Split(doc, `<div class="pg">`)) - 1; len(pages) != n {
			for i, pg := range pages {
				l := strings.Split(strings.TrimSpace(pg), "\n")
				t.Logf("page %d: %q … %q", i+1, l[:min(3, len(l))], l[len(l)-1])
			}
			t.Fatalf("%s: PDF has %d pages, the HTML %d: a cloud page did not fit", typ, len(pages), n)
		}
		all := squash(strings.Join(pages, ""))
		rows := map[Type]int{Executive: MaxCloudBudgetRows, Cloud: MaxCloudRows}[typ]
		for _, want := range []string{"contoso-platform-shared-services-prod-04", "1,234,568 USD",
			fmt.Sprintf("+ %d more subscriptions (the report's data lists the first %d).", 40-rows, MaxObjects)} {
			if !strings.Contains(all, squash(want)) {
				t.Errorf("%s: the PDF lacks %q", typ, want)
			}
		}
	}
}

// Names come from the clusters and may hold anything, Typst markup and
// code included. The snapshot reaches Typst as data and its strings are
// shown as text, so each name prints as it is: nothing is evaluated,
// formatted, imported or read.
func TestPDFHostileNames(t *testing.T) {
	p := testPDF(t)
	hostile := []string{
		`#eval("1 + 1")`,
		`#read("/etc/passwd")`,
		`#import "@preview/cetz:0.4.0": *`,
		`*bold* _emph_ ` + "`raw`",
		`$x^2$ <label> @ref`,
		`] #[ #{ } // not a comment /* nor this */`,
		`= heading \ backslash ~ --- ...`,
		`#set page(fill: red)`,
		`"quoted" 'single'`,
		`<img src=x onerror=alert(1)>`,
	}
	s := sample()
	s.Report.Name = hostile[7]
	s.Scope.Selector = hostile[6]
	var nojob []Object
	for i, h := range hostile {
		o := obj(h, "data", true)
		o.Clusters = []string{hostile[(i+1)%len(hostile)]}
		nojob = append(nojob, o)
	}
	s.Objects.NoJob = nojob[:4]
	img := obj(hostile[4], "payments", true)
	img.Count, img.Detail = 3, hostile[5]
	s.Objects.RiskyImages = []Object{img}
	s.Objects.Outside = []Object{obj(hostile[8], "platform", false)}
	s.Current.Security.CISClusters = []ClusterScoreFact{{Cluster: hostile[9], Score: 84}}
	s.Summary = Summarize(s)
	pdf := renderPDF(t, p, s)
	text := squash(strings.Join(textOf(t, pdf), "\n"))
	for _, h := range hostile {
		if !strings.Contains(text, squash(h)) {
			t.Errorf("the PDF does not print %q as it is", h)
		}
	}
	if strings.Contains(text, "root:") {
		t.Error("the PDF holds a file of the host")
	}
}

// A name with characters the fonts lack still gives a report: they print
// as boxes, the rest of the name as it is.
func TestPDFCharactersOutsideTheFonts(t *testing.T) {
	p := testPDF(t)
	s := sample()
	s.Objects.NoJob = []Object{obj("ödeme-şğıİ-数据库-🙂", "data", true)}
	s.Summary = Summarize(s)
	if text := strings.Join(textOf(t, renderPDF(t, p, s)), "\n"); !strings.Contains(text, "ödeme-şğıİ-") {
		t.Error("the PDF lacks the name's Turkish letters")
	}
}

// The templates read nothing but data.json and logo.svg, call no eval,
// import no package and make no link, so no part of the data is ever code,
// a path or a URL.
func TestPDFTemplatesAreClosed(t *testing.T) {
	files, err := fs.Glob(templateFS, "templates/v*/*.typ")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Typst templates: %v", err)
	}
	call := regexp.MustCompile(`(?:^|[^\w.-])(eval|read|json|yaml|toml|csv|xml|cbor|image|plugin|link)\s*\(("[^"]*")?`)
	imp := regexp.MustCompile(`\b(import|include)\s+("[^"]*")?`)
	allowed := map[string]bool{`json("data.json"`: true, `image("logo.svg"`: true}
	for _, f := range files {
		b, _ := fs.ReadFile(templateFS, f)
		for _, line := range strings.Split(string(b), "\n") {
			code, _, _ := strings.Cut(line, "//")
			for _, m := range call.FindAllStringSubmatch(code, -1) {
				if !allowed[m[1]+"("+m[2]] {
					t.Errorf("%s: %s", f, strings.TrimSpace(line))
				}
			}
			for _, m := range imp.FindAllStringSubmatch(code, -1) {
				if !strings.HasSuffix(m[2], `.typ"`) || strings.Contains(m[2], "@") || strings.Contains(m[2], "/") {
					t.Errorf("%s: %s", f, strings.TrimSpace(line))
				}
			}
		}
	}
}

// Typst runs in its own directory: it reads no file outside it, downloads
// no package, and is stopped at the time limit.
func TestPDFSandbox(t *testing.T) {
	p := testPDF(t)
	run := func(t *testing.T, p *PDF, main string) error {
		t.Helper()
		parent := t.TempDir()
		if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("canary-outside-root"), 0o600); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(parent, "root")
		if err := writeTree(filepath.Join(dir, "fonts"), "fonts", fontFS, nil); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "main.typ"), []byte(main), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := p.run(context.Background(), dir, "main.typ", time.Unix(0, 0))
		return err
	}
	t.Run("file outside its directory", func(t *testing.T) {
		for _, path := range []string{"../secret.txt", "/../secret.txt", "/etc/passwd"} {
			if err := run(t, p, `#read("`+path+`")`); err == nil {
				t.Errorf("Typst read %s", path)
			}
		}
	})
	t.Run("package download", func(t *testing.T) {
		start := time.Now()
		err := run(t, p, `#import "@preview/example:0.1.0": *`)
		if err == nil {
			t.Fatal("Typst downloaded a package")
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("a refused download took %s", d)
		}
	})
	t.Run("time limit", func(t *testing.T) {
		slow := &PDF{Typst: p.Typst, Timeout: time.Second}
		start := time.Now()
		err := run(t, slow, `#for i in range(100000) { for j in range(100000) { } }`)
		if err == nil || !strings.Contains(err.Error(), "longer than 1s") {
			t.Fatalf("got %v, want the time limit", err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("stopped after %s", d)
		}
	})
	t.Run("no binary", func(t *testing.T) {
		if _, err := (&PDF{}).RenderPDF(context.Background(), sample()); err == nil {
			t.Fatal("rendered without a typst binary")
		}
	})
}

// A snapshot renders with the PDF templates of its version; an unknown
// version is refused.
func TestPDFVersion(t *testing.T) {
	p := testPDF(t)
	for _, v := range []string{"0", "../v1", "1/..", ""} {
		s := sample()
		s.TemplateVersion = v
		if _, err := p.RenderPDF(context.Background(), s); err == nil {
			t.Errorf("template version %q rendered", v)
		}
	}
}

// The PDF embeds the three fonts of the web UI and no other: Typst reads
// only the fonts shipped in the binary, never the host's or its own.
func TestPDFFonts(t *testing.T) {
	p := testPDF(t)
	pdf := renderPDF(t, p, sample())
	var families []string
	for _, m := range regexp.MustCompile(`/BaseFont/[A-Z]{6}\+([A-Za-z]+)-`).FindAllSubmatch(pdf, -1) {
		if f := string(m[1]); !slices.Contains(families, f) {
			families = append(families, f)
		}
	}
	slices.Sort(families)
	if want := []string{"Inter", "JetBrainsMono", "SpaceGrotesk"}; !slices.Equal(families, want) {
		t.Errorf("fonts %v, want %v", families, want)
	}
	if fd, ff := bytes.Count(pdf, []byte("/Type/FontDescriptor")), bytes.Count(pdf, []byte("/FontFile2")); fd == 0 || fd != ff {
		t.Errorf("%d font descriptors, %d embedded fonts", fd, ff)
	}
}

// The fonts are the pinned upstream files (fonts/SHA256SUMS) under the SIL
// Open Font License 1.1, as the web UI's: each says so in its name table
// and its licence ships beside it.
func TestFontLicences(t *testing.T) {
	sums, err := os.ReadFile(filepath.Join("fonts", "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			want[f[1]] = f[0]
		}
	}
	entries, _ := fs.ReadDir(fontFS, "fonts")
	if len(entries) != len(want) {
		t.Errorf("%d fonts embedded, %d in SHA256SUMS", len(entries), len(want))
	}
	licence := map[string]string{"Inter": "OFL-Inter.txt", "JetBrainsMono": "OFL-JetBrainsMono.txt", "SpaceGrotesk": "OFL-SpaceGrotesk.txt"}
	for _, e := range entries {
		b, _ := fs.ReadFile(fontFS, "fonts/"+e.Name())
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != want[e.Name()] {
			t.Errorf("%s: SHA-256 %s, SHA256SUMS %q", e.Name(), got, want[e.Name()])
		}
		if l := fontName(b, 13); !strings.Contains(l, "SIL Open Font License") {
			t.Errorf("%s: licence %q", e.Name(), l)
		}
		family, _, _ := strings.Cut(e.Name(), "-")
		text, err := os.ReadFile(filepath.Join("fonts", licence[family]))
		if err != nil || !bytes.Contains(text, []byte("SIL OPEN FONT LICENSE Version 1.1")) {
			t.Errorf("%s: no OFL 1.1 text in fonts/%s (%v)", e.Name(), licence[family], err)
		}
	}
}

// fontName is the Windows (UTF-16) entry id of a TrueType font's name table.
func fontName(b []byte, id uint16) string {
	if len(b) < 12 {
		return ""
	}
	tables := int(binary.BigEndian.Uint16(b[4:]))
	for i := 0; i < tables && 12+16*i+16 <= len(b); i++ {
		rec := b[12+16*i:]
		if string(rec[:4]) != "name" {
			continue
		}
		off := int(binary.BigEndian.Uint32(rec[8:]))
		if off+6 > len(b) {
			return ""
		}
		name := b[off:]
		count, strs := int(binary.BigEndian.Uint16(name[2:])), int(binary.BigEndian.Uint16(name[4:]))
		for j := 0; j < count && 6+12*j+12 <= len(name); j++ {
			r := name[6+12*j:]
			if binary.BigEndian.Uint16(r) != 3 || binary.BigEndian.Uint16(r[6:]) != id {
				continue
			}
			l, o := int(binary.BigEndian.Uint16(r[8:])), int(binary.BigEndian.Uint16(r[10:]))
			if strs+o+l > len(name) {
				return ""
			}
			raw := name[strs+o : strs+o+l]
			w := make([]uint16, len(raw)/2)
			for k := range w {
				w[k] = binary.BigEndian.Uint16(raw[2*k:])
			}
			return string(utf16.Decode(w))
		}
	}
	return ""
}
