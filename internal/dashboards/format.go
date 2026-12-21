// Package dashboards holds the built-in Metrics dashboards (SPEC §23.5):
// one YAML file per dashboard in builtin/, embedded and decoded strictly,
// with the JSON Schema in schema.json. Dashboards are read-only in v1. The
// server places the variables' values into the queries itself, escaped and
// only inside quoted label matchers (interpolate.go): viewers never send
// PromQL.
package dashboards

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Dashboard is one definition.
type Dashboard struct {
	ID          string `yaml:"id" json:"id"`
	Version     int    `yaml:"version" json:"version"`
	Title       string `yaml:"title" json:"title"`
	Group       string `yaml:"group" json:"group"` // kubernetes, components, war-room
	Description string `yaml:"description" json:"description"`
	// Sources names where the data comes from, shown on the page.
	Sources string `yaml:"sources" json:"sources"`
	Layout  string `yaml:"layout" json:"layout"` // grid, tv
	// Requires: the metrics the dashboard needs. It has data in a cluster
	// when each requirement has one of its names there.
	Requires  []Requirement `yaml:"requires" json:"requires"`
	Variables []Variable    `yaml:"variables" json:"variables"`
	Panels    []Panel       `yaml:"panels" json:"panels"`
}

// Requirement is satisfied by any one of its metric names.
type Requirement struct {
	Any []string `yaml:"any" json:"any"`
}

// Variable is a dashboard variable besides the cluster: label_values of a
// label on a selector.
type Variable struct {
	Name  string `yaml:"name" json:"name"`
	Label string `yaml:"label" json:"label"`
	// Query is label_values(<selector>, <label>); the selector may use the
	// variables declared before this one.
	Query string `yaml:"query" json:"query"`
	// All offers "All" (the default when set); Multi allows several values.
	All   bool `yaml:"all" json:"all"`
	Multi bool `yaml:"multi" json:"multi"`
}

// Threshold colours a value at or above it.
type Threshold struct {
	Value float64 `yaml:"value" json:"value"`
	State string  `yaml:"state" json:"state"` // warn, crit
}

// Query is one PromQL query of a panel.
type Query struct {
	Expr string `yaml:"expr" json:"expr"`
	// Legend is a template of label names in {{ }}: "{{namespace}}/{{pod}}".
	Legend string `yaml:"legend" json:"legend"`
}

// Column is a value column of a table: the value of one query per row.
type Column struct {
	Label string `yaml:"label" json:"label"`
	Query int    `yaml:"query" json:"query"`
	Unit  string `yaml:"unit" json:"unit"`
}

// Link goes from a panel (or a table's rows) to another page of Olympos:
// a path that may use {{label}} of a row and $variables.
type Link struct {
	Title string `yaml:"title" json:"title"`
	To    string `yaml:"to" json:"to"`
}

// Panel is one panel.
type Panel struct {
	ID       string `yaml:"id" json:"id"`
	Type     string `yaml:"type" json:"type"` // stat, timeseries, bar, gauge, table, text
	Title    string `yaml:"title" json:"title"`
	Subtitle string `yaml:"subtitle" json:"subtitle"`
	// Span of the 12-column grid (1–12); Rows the height in rows (default 1).
	Span int    `yaml:"span" json:"span"`
	Rows int    `yaml:"rows" json:"rows"`
	Unit string `yaml:"unit" json:"unit"`
	// Max of a gauge (default 100 for percent, 1 for percentunit).
	Max        *float64    `yaml:"max" json:"max,omitempty"`
	Thresholds []Threshold `yaml:"thresholds" json:"thresholds"`
	Queries    []Query     `yaml:"queries" json:"queries"`
	// Sparkline: a stat with a small chart (a range query; the value is the
	// last point).
	Sparkline bool `yaml:"sparkline" json:"sparkline"`
	// Stack and Area: a timeseries' look.
	Stack bool `yaml:"stack" json:"stack"`
	Area  bool `yaml:"area" json:"area"`
	// Table: the labels that make a row, the value columns, the order by
	// the first column, and the rows shown.
	RowLabels []string `yaml:"rowLabels" json:"row_labels"`
	Columns   []Column `yaml:"columns" json:"columns"`
	Sort      string   `yaml:"sort" json:"sort"` // desc (default) or asc
	Limit     int      `yaml:"limit" json:"limit"`
	// Expects: the metrics shown with "No data"; Hint one line more.
	Expects []string `yaml:"expects" json:"expects"`
	Hint    string   `yaml:"hint" json:"hint"`
	// None is what a panel of events (restarts, reconnects), whose query
	// keeps only non-zero values, says when it selects no series while
	// one of its expected metrics exists: nothing happened, which is not
	// No data (No restarts in this range).
	None string `yaml:"none" json:"none,omitempty"`
	// Text of a text panel (plain text, never markup).
	Text  string `yaml:"text" json:"text"`
	Links []Link `yaml:"links" json:"links"`
	// RowLink links each row of a table.
	RowLink *Link `yaml:"rowLink" json:"row_link,omitempty"`
}

// Kinds of value.
var (
	panelTypes = map[string]bool{"stat": true, "timeseries": true, "bar": true, "gauge": true, "table": true, "text": true}
	units      = map[string]bool{"": true, "none": true, "percent": true, "percentunit": true, "bytes": true, "Bps": true,
		"bitsps": true, "seconds": true, "ms": true, "cores": true, "ops": true, "reqps": true, "count": true, "days": true}
	groups   = map[string]bool{"kubernetes": true, "components": true, "war-room": true}
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	varRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	metricRe = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelRe  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	// labelValues is label_values(<selector>, <label>).
	labelValues = regexp.MustCompile(`^label_values\(\s*(.+?)\s*,\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)$`)
)

// MaxExpr is the longest query of a definition (the guard's limit).
const MaxExpr = 16 << 10

// Decode reads one definition strictly: an unknown field, a second
// document or a value of the wrong type is an error.
func Decode(r io.Reader) (*Dashboard, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var d Dashboard
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("one document per file")
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

// Validate checks a definition, its variables' use included: every
// variable a query names is declared, and stands only inside a quoted label
// matcher (CheckPlacement).
func (d *Dashboard) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if !idRe.MatchString(d.ID) {
		add("id %q", d.ID)
	}
	if d.Version < 1 {
		add("version must be at least 1")
	}
	if d.Title == "" {
		add("title is required")
	}
	if !groups[d.Group] {
		add("group %q", d.Group)
	}
	if d.Layout == "" {
		d.Layout = "grid"
	}
	if d.Layout != "grid" && d.Layout != "tv" {
		add("layout %q", d.Layout)
	}
	if len(d.Requires) == 0 && d.Layout == "grid" {
		add("requires is empty")
	}
	for _, r := range d.Requires {
		if len(r.Any) == 0 {
			add("a requirement without names")
		}
		for _, n := range r.Any {
			if !metricRe.MatchString(n) {
				add("required metric %q", n)
			}
		}
	}
	declared := map[string]*Variable{}
	for i := range d.Variables {
		v := &d.Variables[i]
		if !varRe.MatchString(v.Name) || v.Name == "cluster" || strings.HasPrefix(v.Name, "__") {
			add("variable name %q", v.Name)
		}
		if declared[v.Name] != nil {
			add("variable %q twice", v.Name)
		}
		m := labelValues.FindStringSubmatch(v.Query)
		if m == nil {
			add("variable %s: query must be label_values(<selector>, <label>)", v.Name)
		} else if err := CheckPlacement(m[1], declared); err != nil {
			add("variable %s: %v", v.Name, err)
		}
		declared[v.Name] = v
	}
	ids := map[string]bool{}
	for i := range d.Panels {
		p := &d.Panels[i]
		where := "panel " + p.ID
		if !idRe.MatchString(p.ID) || ids[p.ID] {
			add("panel id %q", p.ID)
		}
		ids[p.ID] = true
		if !panelTypes[p.Type] {
			add("%s: type %q", where, p.Type)
		}
		if p.Title == "" {
			add("%s: title is required", where)
		}
		if p.Span == 0 {
			p.Span = 12
		}
		if p.Span < 1 || p.Span > 12 {
			add("%s: span %d", where, p.Span)
		}
		if p.Rows == 0 {
			p.Rows = 1
		}
		if !units[p.Unit] {
			add("%s: unit %q", where, p.Unit)
		}
		for _, t := range p.Thresholds {
			if t.State != "warn" && t.State != "crit" {
				add("%s: threshold state %q", where, t.State)
			}
		}
		if p.Type == "text" {
			if p.Text == "" || len(p.Queries) > 0 {
				add("%s: a text panel has text and no query", where)
			}
			continue
		}
		if len(p.Queries) == 0 || len(p.Queries) > 8 {
			add("%s: 1 to 8 queries", where)
		}
		if len(p.Expects) == 0 {
			add("%s: expects names the metrics shown with No data", where)
		}
		for _, n := range p.Expects {
			if !metricRe.MatchString(n) {
				add("%s: expected metric %q", where, n)
			}
		}
		if p.None != "" && (p.Type == "stat" || p.Type == "gauge" || len(p.None) > 80) {
			add("%s: none is for a chart or a table, at most 80 characters", where)
		}
		for qi, q := range p.Queries {
			if q.Expr == "" || len(q.Expr) > MaxExpr {
				add("%s: query %d is empty or too long", where, qi)
				continue
			}
			if err := CheckPlacement(q.Expr, declared); err != nil {
				add("%s: query %d: %v", where, qi, err)
			}
			for _, name := range legendLabels(q.Legend) {
				if !labelRe.MatchString(name) {
					add("%s: legend label %q", where, name)
				}
			}
		}
		if p.Type == "table" {
			if len(p.RowLabels) == 0 || len(p.Columns) == 0 {
				add("%s: a table has rowLabels and columns", where)
			}
			for _, c := range p.Columns {
				if c.Query < 0 || c.Query >= len(p.Queries) || !units[c.Unit] {
					add("%s: column %q", where, c.Label)
				}
			}
			if p.Sort != "" && p.Sort != "asc" && p.Sort != "desc" {
				add("%s: sort %q", where, p.Sort)
			}
		}
		for _, l := range append(append([]Link{}, p.Links...), linkOrNone(p.RowLink)...) {
			if !strings.HasPrefix(l.To, "/") || strings.HasPrefix(l.To, "//") || strings.ContainsAny(l.To, "\\\"'<> ") {
				add("%s: link %q must be a path in Olympos", where, l.To)
			}
		}
	}
	if len(d.Panels) == 0 {
		add("no panels")
	}
	if len(errs) > 0 {
		return fmt.Errorf("dashboard %s: %s", d.ID, strings.Join(errs, "; "))
	}
	return nil
}

func linkOrNone(l *Link) []Link {
	if l == nil {
		return nil
	}
	return []Link{*l}
}

var legendRe = regexp.MustCompile(`\{\{\s*([^}\s]*)\s*\}\}`)

func legendLabels(t string) []string {
	var out []string
	for _, m := range legendRe.FindAllStringSubmatch(t, -1) {
		out = append(out, m[1])
	}
	return out
}

// Legend renders a legend template with a series' labels; without a
// template, the labels themselves.
func Legend(t string, labels map[string]string) string {
	if t == "" {
		keys := make([]string, 0, len(labels))
		for k := range labels {
			if k != "__name__" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if len(keys) == 0 {
			return ""
		}
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%s=%q", k, labels[k])
		}
		b.WriteByte('}')
		return b.String()
	}
	return legendRe.ReplaceAllStringFunc(t, func(m string) string {
		return labels[legendRe.FindStringSubmatch(m)[1]]
	})
}

// Panel returns a panel by ID.
func (d *Dashboard) Panel(id string) (*Panel, bool) {
	for i := range d.Panels {
		if d.Panels[i].ID == id {
			return &d.Panels[i], true
		}
	}
	return nil, false
}

// Variable returns a variable by name.
func (d *Dashboard) Variable(name string) (*Variable, bool) {
	for i := range d.Variables {
		if d.Variables[i].Name == name {
			return &d.Variables[i], true
		}
	}
	return nil, false
}

// Metrics lists every metric name the dashboard requires, sorted.
func (d *Dashboard) Metrics() []string {
	set := map[string]bool{}
	for _, r := range d.Requires {
		for _, n := range r.Any {
			set[n] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

//go:embed builtin/*.yaml
var builtin embed.FS

// Set is the built-in dashboards, in a stable order.
type Set struct {
	list []*Dashboard
	byID map[string]*Dashboard
}

// Builtin loads the embedded dashboards. A test decodes every file, so an
// invalid one never ships.
func Builtin() (*Set, error) { return Load(builtin, "builtin") }

// Load reads every .yaml file of dir in fsys.
func Load(fsys fs.FS, dir string) (*Set, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	s := &Set{byID: map[string]*Dashboard{}}
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".yaml" {
			continue
		}
		b, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		d, err := Decode(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if d.ID+".yaml" != e.Name() {
			return nil, fmt.Errorf("%s: id %s does not match the file name", e.Name(), d.ID)
		}
		s.byID[d.ID] = d
		s.list = append(s.list, d)
	}
	order := map[string]int{"kubernetes": 0, "components": 1, "war-room": 2}
	sort.SliceStable(s.list, func(i, j int) bool {
		a, b := s.list[i], s.list[j]
		if order[a.Group] != order[b.Group] {
			return order[a.Group] < order[b.Group]
		}
		return rank(a.ID) < rank(b.ID)
	})
	return s, nil
}

// rank orders the dashboards as the design's table does.
func rank(id string) int {
	for i, x := range []string{"k8s-cluster", "k8s-nodes", "k8s-workloads", "k8s-pod", "k8s-volumes", "k8s-coredns",
		"k8s-ingress-nginx", "prometheus", "postgresql", "vault", "clickhouse", "nats", "kyverno", "falco", "olympos", "war-room"} {
		if x == id {
			return i
		}
	}
	return 100
}

// All returns the dashboards in order.
func (s *Set) All() []*Dashboard { return s.list }

// Get returns a dashboard by ID.
func (s *Set) Get(id string) (*Dashboard, bool) {
	d, ok := s.byID[id]
	return d, ok
}
