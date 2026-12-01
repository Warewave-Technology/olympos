package reports

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	osexec "os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// The PDF renderer (decisions 9 and 10): Typst over the same view as the
// HTML (render.go's newView), so the PDF and the HTML print the same
// strings from the same snapshot fields. The view goes to Typst as data,
// data.json, which the templates read with json() and show as text; it is
// never Typst source, so a name with Typst markup in it prints as it is.
//
// Typst runs as a subprocess in a private temporary directory that holds
// only the templates of the snapshot's version, the fonts and data.json; it
// is its root, so Typst reads no file outside it. It reads only the fonts
// shipped in the binary (fonts/), never the host's or its own, so the PDF
// does not depend on the host. It has no network: the templates import no
// package, its package directories are empty, and its proxy is a closed
// port, so a download fails at once. The creation date is the snapshot's
// generated_at, so the same snapshot gives the same PDF.

//go:embed fonts/*.ttf
var fontFS embed.FS

// DefaultPDFTimeout bounds one rendering.
const DefaultPDFTimeout = time.Minute

// MaxPDFBytes is the largest PDF the renderer returns.
const MaxPDFBytes = 32 << 20

// PDF renders report PDFs with Typst.
type PDF struct {
	// Typst is the typst binary (config reports.typstBin).
	Typst string
	// Timeout bounds one rendering; 0 is DefaultPDFTimeout.
	Timeout time.Duration
}

// RenderPDF renders a snapshot as a PDF document.
func (p *PDF) RenderPDF(ctx context.Context, s *Snapshot) ([]byte, error) {
	v, err := newView(s)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	gen, err := time.Parse(time.RFC3339, s.Report.GeneratedAt)
	if err != nil {
		return nil, fmt.Errorf("snapshot generated_at: %w", err)
	}
	return p.compile(ctx, s.TemplateVersion, data, gen)
}

// RenderRunPDF renders a run's stored snapshot as a PDF: what the archive
// (milestone E) stores as report.pdf and delivery (G) attaches, from the
// snapshot only.
func (p *PDF) RenderRunPDF(ctx context.Context, q store.Querier, runID uuid.UUID) ([]byte, error) {
	var raw []byte
	if err := q.QueryRow(ctx, `SELECT snapshot FROM report_runs WHERE id = $1 AND snapshot IS NOT NULL`, runID).Scan(&raw); err != nil {
		return nil, err
	}
	snap, err := DecodeSnapshot(raw)
	if err != nil {
		return nil, err
	}
	return p.RenderPDF(ctx, snap)
}

// pdfTemplates is the directory of a version's Typst templates.
func pdfTemplates(version string) (string, error) {
	dir := "templates/v" + version
	if strings.ContainsAny(version, "/.") {
		return "", fmt.Errorf("report template version %q: not in this server", version)
	}
	if _, err := fs.Stat(templateFS, dir+"/report.typ"); err != nil {
		return "", fmt.Errorf("report template version %q: no PDF template in this server", version)
	}
	return dir, nil
}

// compile runs Typst on report.typ of the version with data.json.
func (p *PDF) compile(ctx context.Context, version string, data []byte, created time.Time) ([]byte, error) {
	src, err := pdfTemplates(version)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "olympos-report-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := writeTree(dir, src, templateFS, func(name string) bool {
		return strings.HasSuffix(name, ".typ") || strings.HasSuffix(name, ".svg")
	}); err != nil {
		return nil, err
	}
	if err := writeTree(filepath.Join(dir, "fonts"), "fonts", fontFS, nil); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "data.json"), data, 0o600); err != nil {
		return nil, err
	}
	return p.run(ctx, dir, "report.typ", created)
}

// run compiles main in dir (which holds fonts/) to a PDF.
func (p *PDF) run(ctx context.Context, dir, main string, created time.Time) ([]byte, error) {
	if p.Typst == "" {
		return nil, errors.New("report PDF: no typst binary configured (reports.typstBin)")
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = DefaultPDFTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pkgs := filepath.Join(dir, "packages")
	if err := os.Mkdir(pkgs, 0o700); err != nil {
		return nil, err
	}
	out := filepath.Join(dir, "report.pdf")
	// Not PDF/A: it refuses a document with a character the fonts lack, so
	// one name in Chinese or with an emoji would stop the report. Such a
	// character prints as a box instead.
	cmd := osexec.CommandContext(ctx, p.Typst, "compile",
		"--root", dir,
		"--font-path", filepath.Join(dir, "fonts"),
		"--ignore-system-fonts", "--ignore-embedded-fonts",
		"--package-path", pkgs, "--package-cache-path", pkgs,
		"--creation-timestamp", strconv.FormatInt(created.Unix(), 10),
		"--diagnostic-format", "short",
		filepath.Join(dir, main), out)
	cmd.Dir = dir
	// Nothing of the server's environment: no credentials, no proxy, no
	// font or package settings. The proxy is a closed port, so any download
	// fails at once.
	closed := "http://127.0.0.1:9"
	cmd.Env = []string{"TZ=UTC", "LANG=C.UTF-8", "HOME=" + dir, "XDG_CACHE_HOME=" + dir, "XDG_DATA_HOME=" + dir,
		"HTTP_PROXY=" + closed, "HTTPS_PROXY=" + closed, "ALL_PROXY=" + closed,
		"http_proxy=" + closed, "https_proxy=" + closed, "all_proxy=" + closed}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stderr, &stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("report PDF: typst took longer than %s", timeout)
		}
		return nil, fmt.Errorf("report PDF: typst: %w: %s", err, clip(stderr.String(), 2000))
	}
	st, err := os.Stat(out)
	if err != nil {
		return nil, fmt.Errorf("report PDF: typst wrote no PDF: %s", clip(stderr.String(), 2000))
	}
	if st.Size() > MaxPDFBytes {
		return nil, fmt.Errorf("report PDF: %d bytes, more than %d", st.Size(), MaxPDFBytes)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(b, []byte("%PDF-")) {
		return nil, errors.New("report PDF: typst wrote no PDF")
	}
	return b, nil
}

// writeTree copies the files of dir in fsys (not its subdirectories) that
// keep accepts (all when nil) into the directory to, private to the server.
func writeTree(to, dir string, fsys fs.FS, keep func(string) bool) error {
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || (keep != nil && !keep(e.Name())) {
			continue
		}
		b, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// clip cuts s to at most n characters, the last one "…" when it is cut,
// at a character boundary. Invalid UTF-8 and NUL bytes, which PostgreSQL
// refuses in text, are dropped.
func clip(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", ""))
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}
