package restorerunner

import (
	"bytes"
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/testutil"
)

func TestLineOf(t *testing.T) {
	for _, c := range []struct{ engine, version, want string }{
		{"postgresql", "16.4", "16"},
		{"postgresql", "17.0", "17"},
		{"postgresql", "16.4 (Debian 16.4-1.pgdg120+1)", "16"},
		{"postgresql", "16", "16"},
		{"clickhouse", "25.8.3.1", "25.8"},
		{"clickhouse", "24.8.14.39", "24.8"},
	} {
		got, err := LineOf(c.engine, c.version)
		if err != nil || got != c.want {
			t.Errorf("LineOf(%q, %q) = %q, %v; want %q", c.engine, c.version, got, err, c.want)
		}
	}
	for _, c := range []struct{ engine, version string }{
		{"clickhouse", "garbage"},
		{"clickhouse", "25"},
		{"clickhouse", ""},
		{"postgresql", "garbage"},
		{"postgresql", ""},
		{"mysql", "8.0"},
	} {
		if got, err := LineOf(c.engine, c.version); err == nil {
			t.Errorf("LineOf(%q, %q) = %q, want an error", c.engine, c.version, got)
		}
	}
}

// Olympos's own list: the four lines of deploy/runner-images.env, each by
// digest.
func TestOlymposImages(t *testing.T) {
	imgs := OlymposImages()
	digest := regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$`)
	lines := map[string]bool{}
	for _, im := range imgs {
		if !digest.MatchString(im.Image) || im.Source != SourceOlympos || im.Label == "" {
			t.Errorf("image %+v", im)
		}
		lines[im.Engine+" "+im.Line] = true
	}
	for _, want := range []string{"postgresql 16", "postgresql 17", "clickhouse 24.8", "clickhouse 25.8"} {
		if !lines[want] {
			t.Errorf("no Olympos image for %s: %v", want, lines)
		}
	}
	if len(imgs) != 4 {
		t.Errorf("%d images, want 4", len(imgs))
	}
	// A copy: the caller cannot change the list.
	imgs[0].Image = "changed"
	if OlymposImages()[0].Image == "changed" {
		t.Error("OlymposImages returns the package's own slice")
	}
}

// The embedded copy is deploy/runner-images.env, byte for byte
// (scripts/check-runner-images.sh checks the same, and its format).
func TestEmbeddedImagesMatchDeploy(t *testing.T) {
	want, err := os.ReadFile("../../deploy/runner-images.env")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, runnerImagesEnv) {
		t.Fatal("internal/restorerunner/runner_images.env differs from deploy/runner-images.env: copy it")
	}
}

func TestParseImagesRefusesBadLines(t *testing.T) {
	good := "RUNNER_IMAGE_POSTGRESQL_16=postgres@sha256:" + strings.Repeat("a", 64)
	if _, err := parseImages([]byte("# comment\n\n" + good + "\n")); err != nil {
		t.Fatalf("good file: %v", err)
	}
	for _, bad := range []string{
		"RUNNER_IMAGE_POSTGRESQL_16=postgres:16",
		"RUNNER_IMAGE_MYSQL_8=mysql@sha256:" + strings.Repeat("a", 64),
		"RUNNER_IMAGE_CLICKHOUSE_25=clickhouse/clickhouse-server@sha256:" + strings.Repeat("a", 64),
		"OTHER=1",
		good + "\n" + good,
	} {
		if _, err := parseImages([]byte(bad + "\n")); err == nil {
			t.Errorf("parsed %q", bad)
		}
	}
}

// Olympos's image comes first, then the admin approvals of the same line;
// another line's are not returned.
func TestImagesFor(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	img := func(c string) string { return "registry.example/pg@sha256:" + strings.Repeat(c, 64) }
	for _, x := range []struct{ line, image, label string }{{"16", img("b"), "PostGIS"}, {"17", img("c"), "other line"}} {
		if _, err := db.Exec(ctx, `INSERT INTO restore_runner_images (engine, line, image, label) VALUES ('postgresql', $1, $2, $3)`,
			x.line, x.image, x.label); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ImagesFor(ctx, db, "postgresql", "16")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("images %+v", got)
	}
	if got[0].Source != SourceOlympos || got[0].Engine != "postgresql" || got[0].Line != "16" || !strings.HasPrefix(got[0].Image, "postgres@sha256:") {
		t.Errorf("first %+v", got[0])
	}
	if got[1].Source != SourceAdmin || got[1].Image != img("b") || got[1].Label != "PostGIS" || got[1].ID == "" {
		t.Errorf("second %+v", got[1])
	}
	none, err := ImagesFor(ctx, db, "clickhouse", "23.3")
	if err != nil || len(none) != 0 {
		t.Fatalf("a line without images: %+v, %v", none, err)
	}
}
