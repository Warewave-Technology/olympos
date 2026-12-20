package dashboards

// Interpolation (SPEC §23.5, docs/security-model.md › Metrics › The guard):
// the server places a variable's values into a built-in query itself. A
// variable may stand only inside a double-quoted label matcher, such as
// {namespace=~"$namespace"}; its values are escaped for that place: quoted
// as a PromQL string, and for =~ and !~ matched literally (regexp quoted).
// A value can therefore never end the string, add a matcher or change the
// query; CheckPlacement refuses a definition that puts a variable anywhere
// else, and the loader's test runs it on every built-in query.

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// AllValue is the value of "All" for a variable with All.
const AllValue = "$__all"

// Bounds of a variable's values.
const (
	MaxValueBytes = 1024
	MaxValues     = 100
)

// placement is where a variable stands: its name, and the matcher
// operator of the string it is in.
type placement struct {
	name string
	op   string // =, !=, =~, !~
}

// scan walks a query and calls emit for each piece of text outside a
// variable and place for each variable. It fails on a variable outside a
// double-quoted label matcher.
func scan(expr string, emit func(string), place func(placement) error) error {
	depth := 0 // { } of selectors
	i := 0
	for i < len(expr) {
		c := expr[i]
		switch {
		case c == '{':
			depth++
		case c == '}':
			depth--
		case c == '\'' || c == '`':
			end := strings.IndexByte(expr[i+1:], c)
			if end < 0 {
				return errors.New("unterminated string")
			}
			s := expr[i : i+end+2]
			if strings.ContainsRune(s, '$') {
				return errors.New("a variable may stand only in a double-quoted label matcher")
			}
			emit(s)
			i += end + 2
			continue
		case c == '"':
			op, ok := matcherBefore(expr[:i])
			j := i + 1
			start := i
			for ; j < len(expr) && expr[j] != '"'; j++ {
				if expr[j] == '\\' {
					j++
					continue
				}
				if expr[j] != '$' {
					continue
				}
				if !ok || depth <= 0 {
					return errors.New("a variable may stand only in a double-quoted label matcher")
				}
				name, n := varName(expr[j:])
				if name == "" {
					return fmt.Errorf("a $ that names no variable at %d", j)
				}
				emit(expr[start:j])
				if err := place(placement{name: name, op: op}); err != nil {
					return err
				}
				j += n - 1
				start = j + 1
			}
			if j >= len(expr) {
				return errors.New("unterminated string")
			}
			emit(expr[start : j+1])
			i = j + 1
			continue
		case c == '$':
			return errors.New("a variable may stand only in a double-quoted label matcher")
		}
		emit(expr[i : i+1])
		i++
	}
	if depth != 0 {
		return errors.New("unbalanced braces")
	}
	return nil
}

var (
	matcherRe = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*$`)
	varNameRe = regexp.MustCompile(`^\$(?:\{([a-z][a-z0-9_]{0,31})\}|([a-z][a-z0-9_]{0,31}))`)
)

// matcherBefore returns the operator of a label matcher that ends where a
// string starts.
func matcherBefore(s string) (string, bool) {
	m := matcherRe.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	return m[2], true
}

// varName reads $name or ${name} and returns the name and its length.
func varName(s string) (string, int) {
	m := varNameRe.FindStringSubmatch(s)
	if m == nil {
		return "", 0
	}
	if m[1] != "" {
		return m[1], len(m[0])
	}
	return m[2], len(m[0])
}

// CheckPlacement checks that every variable of expr is declared and stands
// inside a double-quoted label matcher; a variable with All or Multi only in
// a regex matcher (=~ or !~).
func CheckPlacement(expr string, declared map[string]*Variable) error {
	return scan(expr, func(string) {}, func(p placement) error {
		v := declared[p.name]
		if v == nil {
			return fmt.Errorf("variable %s is not declared before it is used", p.name)
		}
		if (v.All || v.Multi) && p.op != "=~" && p.op != "!~" {
			return fmt.Errorf("variable %s (All or Multi) only in =~ or !~", p.name)
		}
		return nil
	})
}

// Values are the chosen values of a dashboard's variables.
type Values map[string][]string

// CheckValues checks chosen values against the variables: known names,
// bounded, valid text, one unless Multi, All only where offered. A
// variable without a value takes All (when offered).
func CheckValues(d *Dashboard, vals Values) (Values, error) {
	out := Values{}
	for name, vs := range vals {
		v, ok := d.Variable(name)
		if !ok {
			return nil, fmt.Errorf("unknown variable %s", name)
		}
		if len(vs) == 0 {
			continue
		}
		if len(vs) > MaxValues || len(vs) > 1 && !v.Multi {
			return nil, fmt.Errorf("variable %s: too many values", name)
		}
		for _, x := range vs {
			if x == AllValue {
				if !v.All || len(vs) > 1 {
					return nil, fmt.Errorf("variable %s: All is not offered", name)
				}
				continue
			}
			if x == "" || len(x) > MaxValueBytes || !utf8.ValidString(x) || strings.ContainsAny(x, "\x00") {
				return nil, fmt.Errorf("variable %s: a value is empty, too long or not valid text", name)
			}
		}
		out[name] = vs
	}
	for _, v := range d.Variables {
		if _, ok := out[v.Name]; !ok && v.All {
			out[v.Name] = []string{AllValue}
		}
	}
	return out, nil
}

// Interpolate places checked values into a query. A variable without a
// value is an error.
func Interpolate(expr string, d *Dashboard, vals Values) (string, error) {
	var b strings.Builder
	err := scan(expr, func(s string) { b.WriteString(s) }, func(p placement) error {
		v, ok := d.Variable(p.name)
		if !ok {
			return fmt.Errorf("variable %s is not declared", p.name)
		}
		vs := vals[p.name]
		if len(vs) == 0 {
			return fmt.Errorf("variable %s has no value", p.name)
		}
		regex := p.op == "=~" || p.op == "!~"
		var lit string
		switch {
		case len(vs) == 1 && vs[0] == AllValue:
			if !regex || !v.All {
				return fmt.Errorf("variable %s: All only in a regex matcher", p.name)
			}
			lit = ".*"
		case regex:
			parts := make([]string, len(vs))
			for i, x := range vs {
				parts[i] = regexp.QuoteMeta(x)
			}
			lit = strings.Join(parts, "|")
		case len(vs) == 1:
			lit = vs[0]
		default:
			return fmt.Errorf("variable %s: several values only in a regex matcher", p.name)
		}
		q := strconv.Quote(lit)
		b.WriteString(q[1 : len(q)-1])
		return nil
	})
	if err != nil {
		return "", err
	}
	return b.String(), nil
}
