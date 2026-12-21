package dashboards

import (
	"encoding/json"
	"io/fs"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Every built-in file decodes strictly, names the exporter and version its
// queries were checked against, and places variables only in quoted
// matchers (Validate runs CheckPlacement on every query).
func TestBuiltinDecodes(t *testing.T) {
	s, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.All()) < 8 {
		t.Fatalf("%d dashboards", len(s.All()))
	}
	err = fs.WalkDir(builtin, "builtin", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := fs.ReadFile(builtin, path)
		head := strings.SplitN(string(b), "\nid:", 2)[0]
		if !strings.Contains(head, "Checked against") {
			t.Errorf("%s: the header comment does not name what the queries were checked against", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDecodeIsStrict(t *testing.T) {
	base := "id: x\nversion: 1\ntitle: X\ngroup: kubernetes\nrequires: [{any: [up]}]\npanels:\n  - {id: p, type: stat, title: P, queries: [{expr: up}], expects: [up]}\n"
	if _, err := Decode(strings.NewReader(base)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		base + "unknown: 1\n",
		base + "---\nid: y\n",
		strings.Replace(base, "type: stat", "type: html", 1),
		strings.Replace(base, "expects: [up]", "expects: []", 1),
		strings.Replace(base, "expr: up", `expr: 'x{a="$v"}'`, 1),
		strings.Replace(base, "version: 1", "version: one", 1),
		strings.Replace(base, "group: kubernetes", "group: x", 1),
		base[:strings.Index(base, "panels:")] + "panels: []\n",
		strings.Replace(base, "title: P,", "title: P, links: [{title: x, to: 'https://example.com'}],", 1),
		strings.Replace(base, "title: P,", "title: P, links: [{title: x, to: '//example.com'}],", 1),
	} {
		if _, err := Decode(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

// schema.json and the Go types name the same fields.
func TestSchemaMatchesTheTypes(t *testing.T) {
	raw, err := os.ReadFile("schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]any `json:"properties"`
		Defs       map[string]struct {
			Properties map[string]any `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	check := func(name string, typ reflect.Type, props map[string]any) {
		var fields, inSchema []string
		for i := 0; i < typ.NumField(); i++ {
			fields = append(fields, strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0])
		}
		for k := range props {
			inSchema = append(inSchema, k)
		}
		sort.Strings(fields)
		sort.Strings(inSchema)
		if strings.Join(fields, ",") != strings.Join(inSchema, ",") {
			t.Errorf("%s: fields %v, schema %v", name, fields, inSchema)
		}
	}
	check("dashboard", reflect.TypeOf(Dashboard{}), schema.Properties)
	check("panel", reflect.TypeOf(Panel{}), schema.Defs["panel"].Properties)
	check("variable", reflect.TypeOf(Variable{}), schema.Defs["variable"].Properties)
	check("query", reflect.TypeOf(Query{}), schema.Defs["query"].Properties)
	check("column", reflect.TypeOf(Column{}), schema.Defs["column"].Properties)
	check("threshold", reflect.TypeOf(Threshold{}), schema.Defs["threshold"].Properties)
	check("link", reflect.TypeOf(Link{}), schema.Defs["link"].Properties)
}

func TestLegendAndLinks(t *testing.T) {
	if got := Legend("{{namespace}}/{{ pod }}", map[string]string{"namespace": "a", "pod": "b"}); got != "a/b" {
		t.Fatal(got)
	}
	if got := Legend("", map[string]string{"__name__": "up", "job": "x"}); got != `{job="x"}` {
		t.Fatal(got)
	}
	link := ExpandLink("/monitoring/metrics/k8s-pod?cluster=$cluster&var-namespace={{namespace}}&var-pod={{pod}}", [16]byte{},
		Values{}, map[string]string{"namespace": "a&b=c", "pod": "$cluster/../x"})
	if link != "/monitoring/metrics/k8s-pod?cluster=00000000-0000-0000-0000-000000000000&var-namespace=a%26b%3Dc&var-pod=%24cluster%2F..%2Fx" {
		t.Fatal(link)
	}
}

// A stat that falls back to 0 does so only where its metric exists: or on
// () (0 * count(<metric>)), never or vector(0), which showed OOM kills 0 on
// a cluster without kube-state-metrics (v0.11.0-rc.1 lab test).
func TestNoQueryFallsBackToZeroWithoutItsMetric(t *testing.T) {
	set, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range set.All() {
		for _, p := range d.Panels {
			for _, q := range p.Queries {
				if strings.Contains(strings.ReplaceAll(q.Expr, " ", ""), "vector(0)") {
					t.Errorf("%s/%s: %s", d.ID, p.ID, q.Expr)
				}
			}
		}
	}
}
