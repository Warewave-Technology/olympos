package restorerunner

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// Engines a restore runner can start a server of.
const (
	EnginePostgreSQL = "postgresql"
	EngineClickHouse = "clickhouse"
)

// Where an image comes from (Image.Source).
const (
	// SourceOlympos: the release's own list, deploy/runner-images.env.
	SourceOlympos = "olympos"
	// SourceAdmin: an admin's approval (restore_runner_images).
	SourceAdmin = "admin"
)

// Image is an image a restore test may run for a version line, pinned by
// digest.
type Image struct {
	// ID is the approval's id; empty for Olympos's own images.
	ID     string `json:"id,omitempty"`
	Engine string `json:"engine"`
	Line   string `json:"line"`
	Image  string `json:"image"`
	Label  string `json:"label"`
	Source string `json:"source"`
}

// runnerImagesEnv is deploy/runner-images.env, byte for byte
// (scripts/check-runner-images.sh, TestEmbeddedImagesMatchDeploy).
//
//go:embed runner_images.env
var runnerImagesEnv []byte

var olymposImages = mustParseImages(runnerImagesEnv)

// digestRe is the only image form a runner runs: <repo>@sha256:<64 hex>.
// The same pattern is the database check of restore_runner_images.image.
var digestRe = regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$`)

// lineRe is the form of a line per engine: a PostgreSQL major version
// (10 and later), a ClickHouse release line.
var lineRe = map[string]*regexp.Regexp{
	EnginePostgreSQL: regexp.MustCompile(`^[1-9][0-9]{0,2}$`),
	EngineClickHouse: regexp.MustCompile(`^[1-9][0-9]{0,2}\.[0-9]{1,2}$`),
}

var envLineRe = regexp.MustCompile(`^RUNNER_IMAGE_(POSTGRESQL|CLICKHOUSE)_([0-9]+(?:_[0-9]+)?)=(.+)$`)

func mustParseImages(b []byte) []Image {
	imgs, err := parseImages(b)
	if err != nil {
		panic("internal/restorerunner/runner_images.env: " + err.Error())
	}
	return imgs
}

// parseImages reads runner-images.env: RUNNER_IMAGE_<ENGINE>_<LINE, dots
// as underscores>=<repo>@sha256:<digest>, comments and blank lines.
func parseImages(b []byte) ([]Image, error) {
	var out []Image
	seen := map[string]bool{}
	for n, raw := range bytes.Split(b, []byte("\n")) {
		line := strings.TrimSpace(string(raw))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := envLineRe.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("line %d: not RUNNER_IMAGE_<ENGINE>_<LINE>=<image>", n+1)
		}
		engine := strings.ToLower(m[1])
		ln := strings.ReplaceAll(m[2], "_", ".")
		if !lineRe[engine].MatchString(ln) {
			return nil, fmt.Errorf("line %d: %q is not a %s line", n+1, ln, engine)
		}
		if !digestRe.MatchString(m[3]) {
			return nil, fmt.Errorf("line %d: the image must be pinned by digest", n+1)
		}
		if seen[engine+" "+ln] {
			return nil, fmt.Errorf("line %d: %s %s twice", n+1, engine, ln)
		}
		seen[engine+" "+ln] = true
		out = append(out, Image{Engine: engine, Line: ln, Image: m[3], Label: engineName(engine) + " " + ln, Source: SourceOlympos})
	}
	return out, nil
}

func engineName(engine string) string {
	if engine == EngineClickHouse {
		return "ClickHouse"
	}
	return "PostgreSQL"
}

// OlymposImages returns the release's own images (deploy/runner-images.env).
func OlymposImages() []Image {
	return append([]Image(nil), olymposImages...)
}

var versionRe = regexp.MustCompile(`^\s*([0-9]+)(?:\.([0-9]+))?`)

// LineOf returns the version line of a server version, as a backup's
// manifest records it: the major version for PostgreSQL ("16.4" → "16"),
// the release line for ClickHouse ("25.8.3.1" → "25.8").
func LineOf(engine, serverVersion string) (string, error) {
	m := versionRe.FindStringSubmatch(serverVersion)
	switch engine {
	case EnginePostgreSQL:
		if m == nil {
			return "", fmt.Errorf("not a PostgreSQL version: %q", serverVersion)
		}
		if major, _ := strconv.Atoi(m[1]); major < 10 {
			return "", fmt.Errorf("PostgreSQL %s is not supported", serverVersion)
		}
		return m[1], nil
	case EngineClickHouse:
		if m == nil || m[2] == "" {
			return "", fmt.Errorf("not a ClickHouse version: %q", serverVersion)
		}
		return m[1] + "." + m[2], nil
	}
	return "", fmt.Errorf("unknown engine %q", engine)
}

// ImagesFor returns the images a test of engine and line may run:
// Olympos's own first (the default), then the admin approvals, oldest
// first.
func ImagesFor(ctx context.Context, q store.Querier, engine, line string) ([]Image, error) {
	out := []Image{}
	for _, im := range olymposImages {
		if im.Engine == engine && im.Line == line {
			out = append(out, im)
		}
	}
	rows, err := q.Query(ctx, `SELECT id::text, engine, line, image, label FROM restore_runner_images
		WHERE engine = $1 AND line = $2 ORDER BY added_at, id`, engine, line)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		im := Image{Source: SourceAdmin}
		if err := rows.Scan(&im.ID, &im.Engine, &im.Line, &im.Image, &im.Label); err != nil {
			return nil, err
		}
		out = append(out, im)
	}
	return out, rows.Err()
}
