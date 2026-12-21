package dashboards

import (
	"strings"
	"testing"
	"testing/quick"

	"github.com/Warewave-Technology/olympos/internal/promread"
)

func testDash() *Dashboard {
	return &Dashboard{ID: "t", Variables: []Variable{
		{Name: "namespace", Query: "label_values(kube_namespace_labels, namespace)", All: true, Multi: true},
		{Name: "pod", Query: `label_values(kube_pod_info{namespace=~"$namespace"}, pod)`},
	}}
}

func declared(d *Dashboard) map[string]*Variable {
	m := map[string]*Variable{}
	for i := range d.Variables {
		m[d.Variables[i].Name] = &d.Variables[i]
	}
	return m
}

func TestCheckPlacement(t *testing.T) {
	d := testDash()
	for _, ok := range []string{
		`sum(rate(container_cpu_usage_seconds_total{namespace=~"$namespace", pod="$pod"}[5m]))`,
		`kube_pod_info{namespace!~"${namespace}",pod!="x$pod"}`,
		`up`, `sum by (namespace) (x{a="b"})`, `x{a="$"}`[:0] + `y`,
	} {
		if err := CheckPlacement(ok, declared(d)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`sum(rate(x[$window]))`,                   // outside a string
		`x{namespace=~"$nope"}`,                   // not declared
		`x{namespace="$namespace"}`,               // All/Multi in =
		`label_replace(x, "a", "$pod", "b", "c")`, // a string, not a matcher
		`x{pod='$pod'}`,                           // single quotes
		"x{pod=`$pod`}",                           // raw string
		`count_values("$pod", x)`,                 // a string argument
		`x{pod="$pod"} or "$pod"`,                 // a string outside braces
		`x{pod=~"$1"}`,                            // no name
		`x{pod="$pod}`,                            // unterminated
		`$pod`,                                    // bare
	} {
		if err := CheckPlacement(bad, declared(d)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestInterpolateEscapes(t *testing.T) {
	d := testDash()
	expr := `x{namespace=~"$namespace", pod="$pod"}`
	for _, c := range []struct {
		vals Values
		want string
	}{
		{Values{"namespace": {AllValue}, "pod": {"api-1"}}, `x{namespace=~".*", pod="api-1"}`},
		{Values{"namespace": {"a", "b.c"}, "pod": {"p"}}, `x{namespace=~"a|b\\.c", pod="p"}`},
		{Values{"namespace": {`x"}) or up{a="`}, "pod": {`p"} or vector(1) #`}},
			`x{namespace=~"x\"\\}\\) or up\\{a=\"", pod="p\"} or vector(1) #"}`},
		{Values{"namespace": {"n"}, "pod": {"line\nbreak\\"}}, `x{namespace=~"n", pod="line\nbreak\\"}`},
	} {
		got, err := Interpolate(expr, d, c.vals)
		if err != nil || got != c.want {
			t.Errorf("%v: %s %v, want %s", c.vals, got, err, c.want)
		}
	}
	if _, err := Interpolate(expr, d, Values{"namespace": {"a"}}); err == nil {
		t.Fatal("a variable without a value")
	}
	if _, err := Interpolate(`x{pod="$pod"}`, d, Values{"pod": {"a", "b"}}); err == nil {
		t.Fatal("two values in an = matcher")
	}
}

// Whatever the values, the interpolated query has exactly the matchers the
// definition has: a value never ends its string.
func TestInterpolateNeverEscapesTheString(t *testing.T) {
	d := testDash()
	expr := `x{namespace=~"$namespace", pod="$pod"}`
	prop := func(ns, pod string) bool {
		vals, err := CheckValues(d, Values{"namespace": {ns}, "pod": {pod}})
		if err != nil {
			return true // refused before interpolation
		}
		got, err := Interpolate(expr, d, vals)
		if err != nil {
			return false
		}
		// The interpolated query has two strings in one selector, as
		// PromQL's lexer reads them, and nothing after the selector.
		return strings.HasPrefix(got, `x{namespace=~"`) && strings.HasSuffix(got, `"}`) && promStrings(got) == 2
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckValues(t *testing.T) {
	d := testDash()
	v, err := CheckValues(d, Values{"pod": {"p"}})
	if err != nil || v["namespace"][0] != AllValue {
		t.Fatalf("All by default: %v %v", v, err)
	}
	for _, bad := range []Values{
		{"other": {"x"}},
		{"pod": {"a", "b"}},
		{"pod": {AllValue}},
		{"pod": {""}},
		{"pod": {strings.Repeat("a", MaxValueBytes+1)}},
		{"pod": {"\xff"}},
		{"namespace": {AllValue, "a"}},
		{"namespace": make([]string, MaxValues+1)},
	} {
		if _, err := CheckValues(d, bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// promStrings counts the double-quoted strings of a query as PromQL's lexer
// reads them (backslash escapes), or -1 for an unterminated one.
func promStrings(q string) int {
	n := 0
	for i := 0; i < len(q); i++ {
		if q[i] != '"' {
			continue
		}
		j := i + 1
		for ; j < len(q) && q[j] != '"'; j++ {
			if q[j] == '\\' {
				j++
			}
		}
		if j >= len(q) {
			return -1
		}
		n++
		i = j
	}
	return n
}

// Every built-in query passes Explore's check, with its variables placed
// as Explore this query places them, so that a panel's query never opens
// in Explore only to be refused (v0.11.0-rc.1 lab test).
func TestBuiltinQueriesPassExploresCheck(t *testing.T) {
	set, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range set.All() {
		for _, choose := range []func(v Variable) []string{
			func(v Variable) []string { return []string{"orders"} },
			func(v Variable) []string {
				if v.All {
					return []string{AllValue}
				}
				return []string{"orders-pg-0"}
			},
		} {
			vals := Values{}
			for _, v := range d.Variables {
				vals[v.Name] = choose(v)
			}
			for _, p := range d.Panels {
				for _, q := range p.Queries {
					expr, err := Interpolate(q.Expr, d, vals)
					if err != nil {
						t.Fatalf("%s/%s: %v", d.ID, p.ID, err)
					}
					if err := promread.CheckExplore(expr, 11000); err != nil {
						t.Errorf("%s/%s: %s: %v", d.ID, p.ID, expr, err)
					}
					n++
				}
			}
			for _, v := range d.Variables {
				if err := promread.CheckExplore(strings.TrimSuffix(strings.TrimPrefix(v.Query, "label_values("), ")"), 11000); err != nil {
					t.Errorf("%s variable %s: %v", d.ID, v.Name, err)
				}
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d queries checked", n)
	}
}
