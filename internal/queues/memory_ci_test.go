package queues_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// memoryTests are the tests that ci.yml › go-memory runs: the Queues memory
// bounds, which skip under the race detector that go-test runs with.
var memoryTests = []string{
	"TestDatabaseMemoryOfASnapshot",
	"TestDatabaseMemoryOfConcurrentWrites",
	"TestPagesOfConnectionsAtTheBound",
	"TestPagesOfConsumersAtTheBound",
	"TestPagesOfStreamsAtTheBound",
	"TestParallelPageReadsAtTheBound",
}

// TestGoMemoryJobRunsTheMemoryTests: the go-memory job's -run pattern
// matches each memory test and no other, without the race detector, on the
// chart's PostgreSQL. go test passes when a pattern matches nothing, so a
// renamed test, or a pattern edited, would leave the job green without
// measuring (docs/security-review-v0.9.md finding 38). This runs in go-test,
// which every pull request runs.
func TestGoMemoryJobRunsTheMemoryTests(t *testing.T) {
	ci, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	job := jobOf(t, string(ci), "go-memory")
	var cmd string
	for _, l := range strings.Split(job, "\n") {
		if strings.Contains(l, "go test ") {
			if cmd != "" {
				t.Fatalf("go-memory runs go test more than once:\n%s", job)
			}
			cmd = l
		}
	}
	m := regexp.MustCompile(`-run '([^']+)'`).FindStringSubmatch(cmd)
	if m == nil || !strings.Contains(cmd, "-tags dev") || strings.Contains(cmd, "-race") || !strings.Contains(cmd, "./internal/queues/") {
		t.Fatalf("go-memory must run go test -tags dev -run '<pattern>' ./internal/queues/ without -race: %q", cmd)
	}
	for _, want := range []string{`OLYMPOS_REQUIRE_CHART_PG: "1"`, `OLYMPOS_REQUIRE_DB: "1"`, "scripts/chart-postgres-image.sh --mirror"} {
		if !strings.Contains(job, want) {
			t.Errorf("go-memory does not have %s", want)
		}
	}
	run := regexp.MustCompile(strings.ReplaceAll(m[1], `\|`, `|`))
	var matched []string
	for _, name := range testsOfPackage(t) {
		if run.MatchString(name) {
			matched = append(matched, name)
		}
	}
	slices.Sort(matched)
	if !slices.Equal(matched, memoryTests) {
		t.Errorf("go-memory's -run %q matches %v; the memory tests are %v", m[1], matched, memoryTests)
	}
}

// jobOf is the text of one job of a workflow: from "  <name>:" to the next
// job.
func jobOf(t *testing.T, wf, name string) string {
	t.Helper()
	start := strings.Index(wf, "\n  "+name+":\n")
	if start < 0 {
		t.Fatalf("no job %s", name)
	}
	rest := wf[start+1:]
	if end := regexp.MustCompile(`\n  [a-z][a-z0-9-]*:\n`).FindStringIndex(rest[1:]); end != nil {
		rest = rest[:end[0]+1]
	}
	return rest
}

// testsOfPackage are the top-level tests of this package's files, whatever
// their build tags.
func testsOfPackage(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\)`)
	var out []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// TestChartPostgresImage: scripts/chart-postgres-image.sh names exactly
// postgresql.image, also when another image: key is nested under
// postgresql: above it, and the mirror's name carries the digest
// (docs/security-review-v0.9.md finding 38).
func TestChartPostgresImage(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "chart-postgres-image.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const digest = "a2420e9555e2224583fe84d0bb3f0b967e69354ae3a0be55a9c14e251388c4eb"
	const img = "docker.io/library/postgres:16.11-bookworm@sha256:" + digest
	other := "docker.io/library/busybox:1@sha256:" + strings.Repeat("b", 64)
	run := func(values string, args ...string) (string, error) {
		t.Helper()
		f := filepath.Join(t.TempDir(), "values.yaml")
		if err := os.WriteFile(f, []byte(values), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "VALUES="+f, "MIRROR=ghcr.io/example/mirror")
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	for name, values := range map[string]string{
		"plain":            "image: " + other + "\npostgresql:\n  bundled: true\n  image: " + img + "\n  size: 8Gi\n",
		"nested above":     "postgresql:\n  # the exporter\n  exporter:\n    image: " + other + "\n\n  image: " + img + "\n",
		"another key next": "postgresql:\n  image: " + img + "\nmetrics:\n  image: " + other + "\n",
	} {
		if got, err := run(values); err != nil || got != img {
			t.Errorf("%s: %q, %v; want %s", name, got, err, img)
		}
	}
	if got, err := run("postgresql:\n  image: "+img+"\n", "--mirror"); err != nil ||
		got != "ghcr.io/example/mirror/library/postgres:pin-a2420e9555e2@sha256:"+digest {
		t.Errorf("--mirror: %q, %v", got, err)
	}
	for name, values := range map[string]string{
		"only nested": "postgresql:\n  bundled: true\n  exporter:\n    image: " + img + "\n",
		"no digest":   "postgresql:\n  image: docker.io/library/postgres:16.11-bookworm\n",
		"quoted":      "postgresql:\n  image: \"" + img + "\"\n",
	} {
		if got, err := run(values); err == nil {
			t.Errorf("%s: %q, want an error", name, got)
		}
	}
	// The chart's own values.
	cmd := exec.Command("bash", script)
	if out, err := cmd.Output(); err != nil || !strings.HasPrefix(string(out), "docker.io/library/postgres:16") {
		t.Errorf("the chart's values: %q, %v", out, err)
	}
}
