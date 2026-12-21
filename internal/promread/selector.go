package promread

// The selector check of Explore (v0.11.0-rc.1 lab test): a query that reads
// every metric, or a subquery of millions of steps, is refused before it is
// sent, because the limits on the answer (series, bytes) are checked only
// after Prometheus has done the work, and one such query OOM-killed a
// cluster's Prometheus. Olympos has no PromQL parser; this is a lexer that
// knows only what it needs: strings, comments, identifiers, selectors ({…})
// and brackets ([…]). What it cannot read it leaves to Prometheus, which
// refuses a query it cannot parse itself.
//
// The rules, as docs/metrics.md › Limits says them:
//   - every selector names a metric: a metric name (up{job="api"}, or
//     {"up"}), __name__="…", or a __name__=~"…" that does not match every
//     name. A selector that may match any name ({__name__=~".+"},
//     {job="api"}) is refused.
//   - a subquery's range holds at most Explore's points per series
//     (11,000 by default) of its resolution: [1h:1s] is 3,600 steps,
//     [1h:1ms] 3,600,000.

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits that refuse a query before it is sent, besides those of guard.go.
const (
	LimitSelector Limit = "selector"
	LimitSubquery Limit = "subquery"
)

// anyNameProbes are names no regex that narrows __name__ to some metrics
// matches all of: a __name__=~ regex that matches every one of them is
// taken to match any name.
var anyNameProbes = []string{"a", "Z9", "olympos_probe_x", "x:y_total"}

// promKeywords are PromQL's keywords that may stand right before a
// selector; an identifier before "{" that is not one of them is the
// selector's metric name. PromQL's keywords are not case-sensitive.
var promKeywords = map[string]bool{"and": true, "or": true, "unless": true, "atan2": true, "bool": true,
	"group_left": true, "group_right": true, "on": true, "ignoring": true, "by": true, "without": true,
	"offset": true}

// CheckExplore checks the PromQL of an Explore query before it is sent: a
// selector that does not name a metric, and a subquery of more than
// maxPoints steps, are refused (*Refusal).
func CheckExplore(expr string, maxPoints int) error {
	l := lexer{s: expr}
	prev := token{}
	for {
		t := l.next()
		switch t.kind {
		case tokEOF, tokError:
			return nil
		case tokLBrace:
			named := prev.kind == tokIdent && !promKeywords[strings.ToLower(prev.text)]
			ok, err := l.selector(named)
			if err != nil {
				return nil // Prometheus says what is wrong with it.
			}
			if !ok {
				return &Refusal{Limit: LimitSelector}
			}
			t = token{kind: tokRBrace}
		case tokLBracket:
			rng, res, ok := l.bracket()
			if ok && res > 0 {
				if steps := int64(rng / res); steps > int64(maxPoints) {
					return &Refusal{Limit: LimitSubquery, Max: int64(maxPoints), Got: steps}
				}
			}
			t = token{kind: tokRBracket}
		}
		prev = t
	}
}

type tokKind int

const (
	tokEOF tokKind = iota
	tokError
	tokIdent
	tokString
	tokLBrace
	tokRBrace
	tokLBracket
	tokRBracket
	tokComma
	tokOp // = != =~ !~
	tokColon
	tokOther
)

type token struct {
	kind tokKind
	text string // an identifier, a string's value, an operator
}

type lexer struct {
	s string
	i int
}

func isIdentStart(c byte) bool {
	return c == '_' || c == ':' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentChar(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

// next reads the next token, skipping blanks and comments.
func (l *lexer) next() token {
	for l.i < len(l.s) {
		c := l.s[l.i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			l.i++
		case c == '#':
			for l.i < len(l.s) && l.s[l.i] != '\n' {
				l.i++
			}
		case c == '"' || c == '\'' || c == '`':
			v, ok := l.str(c)
			if !ok {
				return token{kind: tokError}
			}
			return token{kind: tokString, text: v}
		case isIdentStart(c):
			j := l.i
			for l.i < len(l.s) && isIdentChar(l.s[l.i]) {
				l.i++
			}
			return token{kind: tokIdent, text: l.s[j:l.i]}
		case c >= '0' && c <= '9' || c == '.':
			// A number or a duration: digits, letters, dots, signs of an
			// exponent. What it is does not matter here.
			for l.i < len(l.s) && (isIdentChar(l.s[l.i]) || l.s[l.i] == '.') {
				l.i++
			}
			return token{kind: tokOther}
		default:
			l.i++
			switch c {
			case '{':
				return token{kind: tokLBrace}
			case '}':
				return token{kind: tokRBrace}
			case '[':
				return token{kind: tokLBracket}
			case ']':
				return token{kind: tokRBracket}
			case ',':
				return token{kind: tokComma}
			case ':':
				return token{kind: tokColon}
			case '=', '!':
				op := string(c)
				if l.i < len(l.s) && (l.s[l.i] == '=' || l.s[l.i] == '~') {
					op += string(l.s[l.i])
					l.i++
				}
				return token{kind: tokOp, text: op}
			}
			return token{kind: tokOther}
		}
	}
	return token{kind: tokEOF}
}

// str reads a string that starts at l.i with quote q and returns its value.
func (l *lexer) str(q byte) (string, bool) {
	l.i++
	if q == '`' {
		end := strings.IndexByte(l.s[l.i:], '`')
		if end < 0 {
			return "", false
		}
		v := l.s[l.i : l.i+end]
		l.i += end + 1
		return v, true
	}
	var b strings.Builder
	rest := l.s[l.i:]
	for len(rest) > 0 {
		if rest[0] == q {
			l.i = len(l.s) - len(rest) + 1
			return b.String(), true
		}
		if rest[0] == '\n' {
			return "", false
		}
		r, _, tail, err := strconv.UnquoteChar(rest, q)
		if err != nil {
			return "", false
		}
		if r < utf8.RuneSelf {
			b.WriteByte(byte(r))
		} else {
			b.WriteRune(r)
		}
		rest = tail
	}
	return "", false
}

// selector reads a selector's matchers after its "{" and says whether it
// names a metric: named (a metric name before the brace), a bare string
// (Prometheus 3's {"name"}), __name__="…", or a __name__=~"…" that does
// not match every name. Matchers joined by "or" name a metric only when
// each group does. An error is a selector the lexer cannot read.
func (l *lexer) selector(named bool) (bool, error) {
	groupNamed, all := named, true
	for {
		t := l.next()
		switch t.kind {
		case tokRBrace:
			return all && groupNamed, nil
		case tokComma:
			continue
		case tokIdent, tokString:
			if t.kind == tokIdent && strings.EqualFold(t.text, "or") {
				all = all && groupNamed
				groupNamed = named
				continue
			}
			op := l.next()
			if t.kind == tokString && (op.kind == tokComma || op.kind == tokRBrace) {
				groupNamed = true // {"metric.name"}
				if op.kind == tokRBrace {
					return all && groupNamed, nil
				}
				continue
			}
			if op.kind != tokOp || op.text == "!" {
				return false, errSelector
			}
			v := l.next()
			if v.kind != tokString {
				return false, errSelector
			}
			if t.text == "__name__" && namesSome(op.text, v.text) {
				groupNamed = true
			}
		default:
			return false, errSelector
		}
	}
}

type selectorError struct{}

func (selectorError) Error() string { return "a selector the check cannot read" }

var errSelector = selectorError{}

// namesSome says whether a __name__ matcher narrows the selector to some
// metrics: = does, != and !~ never do, =~ does unless its regex matches
// every name. A regex that does not compile is left to Prometheus.
func namesSome(op, v string) bool {
	switch op {
	case "=":
		return true
	case "=~":
		re, err := regexp.Compile("^(?:" + v + ")$")
		if err != nil {
			return true
		}
		for _, p := range anyNameProbes {
			if !re.MatchString(p) {
				return true
			}
		}
	}
	return false
}

// bracket reads a range or a subquery after its "[" and returns its range
// and, for a subquery, its resolution (-1 for a range, 0 for a subquery
// without one, which Prometheus evaluates at its evaluation interval). ok
// is false for a bracket it cannot read: a duration it does not know, or
// an expression of durations.
func (l *lexer) bracket() (rng, res time.Duration, ok bool) {
	start := l.i
	end := strings.IndexByte(l.s[l.i:], ']')
	if end < 0 {
		return 0, 0, false
	}
	body := strings.TrimSpace(l.s[start : start+end])
	l.i = start + end + 1
	r, s, sub := strings.Cut(body, ":")
	rng, ok = promDuration(strings.TrimSpace(r))
	if !ok {
		return 0, 0, false
	}
	if !sub {
		return rng, -1, true
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return rng, 0, true
	}
	res, ok = promDuration(s)
	return rng, res, ok
}

var durationPart = regexp.MustCompile(`^([0-9]+)(ms|s|m|h|d|w|y)`)

// promDuration reads a PromQL duration such as 1h30m, or decimal seconds.
func promDuration(s string) (time.Duration, bool) {
	if s == "" {
		return 0, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if f < 0 || f > 1e12 {
			return 0, false
		}
		return time.Duration(f * float64(time.Second)), true
	}
	units := map[string]time.Duration{"ms": time.Millisecond, "s": time.Second, "m": time.Minute, "h": time.Hour,
		"d": 24 * time.Hour, "w": 7 * 24 * time.Hour, "y": 365 * 24 * time.Hour}
	var d time.Duration
	for s != "" {
		m := durationPart.FindStringSubmatch(s)
		if m == nil {
			return 0, false
		}
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || n > 1e9 {
			return 0, false
		}
		d += time.Duration(n) * units[m[2]]
		s = s[len(m[0]):]
	}
	return d, true
}
