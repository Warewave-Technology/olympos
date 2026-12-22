package promread

// What Explore's PromQL would cost the cluster's Prometheus, read before it
// is sent, because the limits on the answer (series, bytes) are checked only
// after Prometheus has done the work, and one query that reads every series
// OOM-killed a cluster's Prometheus (v0.11.0-rc.1 and rc.2 lab tests).
// Olympos has no PromQL parser; this is a lexer that knows only what it
// needs: strings, comments, identifiers, selectors ({…}), parentheses and
// brackets ([…]). A selector or a string it cannot read is a syntax error,
// which it leaves to Prometheus to name.
//
// The rules, as docs/metrics.md › Explore says them:
//   - every selector names a metric: a metric name (up{job="api"}, or
//     {"up"}), __name__="…", or a __name__=~"…" that does not match every
//     name. This gives a plain reason for the common mistake; a regex that
//     matches almost every name passes it, and the third rule stops it.
//   - a subquery's range holds at most Explore's points per series
//     (11,000 by default) of its resolution: [1h:1s] is 3,600 steps,
//     [1h:1ms] 3,600,000.
//   - the series its selectors select, times the steps they are evaluated
//     at, is at most Limits.ExploreMaxSamples: the reader asks Prometheus
//     how many series there are (estimate.go).
//   - offset and @ stand right after a selector, where the count follows
//     them; after a subquery they are refused.
//   - label_replace and label_join do not grow a label past maxLabelBytes:
//     nested ones multiply its length, which no limit on samples sees.
//
// They keep a mistake from exhausting Prometheus. They are no bound on what
// someone who means to can ask of it.

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits that refuse a query before it is sent, besides those of guard.go.
const (
	LimitSelector Limit = "selector"
	LimitSubquery Limit = "subquery"
	LimitSamples  Limit = "samples"
	LimitLabel    Limit = "label"
)

const (
	// maxLabelBytes is the longest label value label_replace and label_join
	// may make, taking the values they read to be labelBytes long.
	maxLabelBytes = 4 << 10
	labelBytes    = 128
)

// anyNameProbes are common names of unlike exporters: a __name__=~ regex
// that matches every one of them is taken to match any name.
var anyNameProbes = []string{"go_goroutines", "kube_pod_info", "node_load1", "container_memory_working_set_bytes",
	"process_cpu_seconds_total"}

// promKeywords are PromQL's keywords that may stand right before a
// selector; an identifier before "{" that is not one of them is the
// selector's metric name. PromQL's keywords are not case-sensitive.
var promKeywords = map[string]bool{"and": true, "or": true, "unless": true, "atan2": true, "bool": true,
	"group_left": true, "group_right": true, "on": true, "ignoring": true, "by": true, "without": true,
	"offset": true}

// labelListKeywords are followed by a list of labels in parentheses, which
// are not metric names.
var labelListKeywords = map[string]bool{"by": true, "without": true, "on": true, "ignoring": true,
	"group_left": true, "group_right": true}

// defaultInterval stands for what Olympos does not know of a Prometheus:
// its evaluation interval (a subquery without a resolution) and its scrape
// interval (the samples a range selector returns). 15 s is the shorter of
// the two usual values.
const defaultInterval = 15 * time.Second

// rangeSamples is how many samples that a function reads from a range count
// as one held: they stay compressed, at 1 to 2 bytes each, where one held
// takes 16. In the v0.11.0-rc.4 lab test four instant increase(…[7d]) at
// once, 33,000 series each, held a Prometheus of 1 GiB at its limit.
const rangeSamples = 16

// use is one vector selector where an expression writes it.
type use struct {
	// sel is the selector as PromQL that Prometheus reads on its own.
	sel string
	// at is its @ modifier: "", "start", "end" or a Unix time; offset the
	// duration of its offset, or "".
	at, offset string
}

// promQL returns the use with start() and end() as the times of the
// query's range: in the count they would be the count's.
func (u use) promQL(start, end time.Time) string {
	s := u.sel
	switch u.at {
	case "":
	case "start":
		s += " @ " + strconv.FormatInt(start.Unix(), 10)
	case "end":
		s += " @ " + strconv.FormatInt(end.Unix(), 10)
	default:
		s += " @ " + u.at
	}
	if u.offset != "" {
		s += " offset " + u.offset
	}
	return s
}

// exprCost is what an expression asks of Prometheus for each series.
type exprCost struct {
	// uses are the expression's vector selectors, one for each time it
	// writes one: Prometheus holds each on its own.
	uses []use
	// subRange is the sum of the subqueries' ranges, in seconds, and
	// resolution their finest resolution (0: no subquery).
	subRange   float64
	resolution time.Duration
	// window is the range of a range selector that is the answer itself
	// (up[1h]), not a function's argument.
	window time.Duration
	// lookback is the longest range of its range selectors.
	lookback time.Duration
}

// steps is how many samples of one series Prometheus holds for the
// expression over rng at step (both 0: an instant query): a subquery is
// evaluated at its own resolution over the query's whole range and its own.
// Every subquery is taken to hold every selector, so this may be too many,
// never too few.
func (c exprCost) steps(rng, step time.Duration) int64 {
	n := 1.0
	if step > 0 {
		n += math.Floor(float64(rng) / float64(step))
	}
	if c.resolution > 0 {
		n = max(n, math.Floor((rng.Seconds()+c.subRange)/c.resolution.Seconds())+1)
	}
	n = max(n, math.Floor(float64(c.window)/float64(defaultInterval))+1)
	if step == 0 {
		// An instant query of a function over a range (increase(x[7d]))
		// reads all of the range.
		n = max(n, math.Floor(float64(c.lookback)/float64(rangeSamples*defaultInterval)))
	}
	return int64(min(n, 1<<53))
}

// CheckExplore checks the PromQL of an Explore query before it is sent: a
// selector that does not name a metric, and a subquery of more than
// maxPoints steps, are refused (*Refusal).
func CheckExplore(expr string, maxPoints int) error {
	_, err := readExpr(expr, maxPoints)
	return err
}

// checks bounds how many expressions are read at once. Reading one is bound
// by its length (TestReadExprMemoryIsBounded) and takes milliseconds; this
// keeps one that is not from being multiplied by the queries of a moment.
var checks = make(chan struct{}, 4)

// readExpr checks an expression as CheckExplore says and returns its cost.
func readExpr(expr string, maxPoints int) (exprCost, error) {
	checks <- struct{}{}
	defer func() { <-checks }()
	l := lexer{s: expr}
	var c exprCost
	// last is the selector just read, which offset and @ may follow, also
	// after its range; nil after anything else.
	var last *use
	add := func(sel string) {
		c.uses = append(c.uses, use{sel: sel})
		last = &c.uses[len(c.uses)-1]
	}
	var parens []paren
	call := ""         // the function the last token names, if a "(" follows
	afterName := false // the last token may be followed by a call's "("
	// selector reads one from its "{"; start is where its text starts.
	selector := func(start int, named bool) (stop bool, err error) {
		ok, err := l.selector(named)
		if err != nil {
			return true, nil // Prometheus says what is wrong with it.
		}
		if !ok {
			return true, &Refusal{Limit: LimitSelector}
		}
		add(l.s[start:l.i])
		return false, nil
	}
	for {
		t := l.next()
		name, fn, prev := false, "", last
		last = nil
		switch t.kind {
		case tokEOF, tokError:
			return c, nil
		case tokAt:
			if prev == nil || !l.at(prev) {
				return c, errModifier
			}
			last = prev
		case tokIdent:
			start := l.i - len(t.text)
			word := strings.ToLower(t.text)
			after := l // the lexer after the next token
			next := after.next()
			switch {
			case labelListKeywords[word]:
				if next.kind == tokLParen {
					l = after
					for k := l.next().kind; k != tokRParen; k = l.next().kind {
						if k == tokEOF || k == tokError {
							return c, nil
						}
					}
				}
				name = true // sum by (job) (…)
			case word == "offset":
				if prev == nil || !l.offset(prev) {
					return c, errModifier
				}
				last = prev
			case promKeywords[word]:
			case next.kind == tokLBrace:
				l = after
				if stop, err := selector(start, true); stop {
					return c, err
				}
			case next.kind == tokLParen:
				name, fn = true, t.text
			case next.kind == tokIdent && (strings.EqualFold(next.text, "by") || strings.EqualFold(next.text, "without")):
				// An aggregation: sum by (job) (…).
			default:
				// A metric name on its own. In braces, so that a name that is
				// also a word of PromQL is read as a name.
				add(`{__name__="` + t.text + `"}`)
			}
		case tokLBrace:
			if stop, err := selector(l.i-1, false); stop {
				return c, err
			}
		case tokString:
			if len(parens) > 0 {
				parens[len(parens)-1].add(t.text)
			}
		case tokLParen:
			parens = append(parens, paren{call: afterName, fn: call})
		case tokRParen:
			if len(parens) == 0 {
				break
			}
			p := parens[len(parens)-1]
			parens = parens[:len(parens)-1]
			label := p.labelBytes()
			if label > maxLabelBytes {
				return c, &Refusal{Limit: LimitLabel, Max: maxLabelBytes, Got: label}
			}
			if len(parens) > 0 {
				outer := &parens[len(parens)-1]
				outer.label = max(outer.label, label)
				if !p.call {
					outer.addAll(p) // ("a")
				}
			}
		case tokLBracket:
			raw := !slices.ContainsFunc(parens, func(p paren) bool { return p.call })
			b := l.bracket()
			switch {
			case b.open:
				return c, nil
			case !b.ok && (b.sub || raw):
				return c, &ErrInvalid{"Explore cannot read a range in [ ]; write it as durations, as in [5m] or [1h:1m]"}
			case !b.sub:
				last = prev
				c.lookback = max(c.lookback, b.rng)
				if raw {
					c.window = max(c.window, b.rng)
				}
			default:
				res := b.res
				if res <= 0 {
					res = defaultInterval
				} else if steps := int64(b.rng / res); steps > int64(maxPoints) {
					return c, &Refusal{Limit: LimitSubquery, Max: int64(maxPoints), Got: steps}
				}
				c.subRange += b.rng.Seconds()
				if c.resolution == 0 || res < c.resolution {
					c.resolution = res
				}
			}
		}
		afterName, call = name, fn
	}
}

var errModifier = &ErrInvalid{"Explore reads offset and @ only right after a selector, as in up offset 5m or rate(up[5m] offset 1w), with a plain duration or time; for a subquery, put offset on the selectors inside it"}

// offset reads the duration of u's offset.
func (l *lexer) offset(u *use) bool {
	sign, t := l.sign()
	if _, ok := promDuration(t.text); t.kind != tokNumber || !ok {
		return false
	}
	u.offset = sign + t.text
	return true
}

// at reads what follows u's @: a Unix time, start() or end().
func (l *lexer) at(u *use) bool {
	sign, t := l.sign()
	if t.kind == tokIdent && sign == "" {
		u.at = strings.ToLower(t.text)
		return (u.at == "start" || u.at == "end") && l.next().kind == tokLParen && l.next().kind == tokRParen
	}
	if _, err := strconv.ParseFloat(t.text, 64); t.kind != tokNumber || err != nil {
		return false
	}
	u.at = sign + t.text
	return true
}

// sign reads a token and the sign before it, if any.
func (l *lexer) sign() (string, token) {
	t := l.next()
	if t.kind == tokOther && (t.text == "-" || t.text == "+") {
		return t.text, l.next()
	}
	return "", t
}

// paren is an open parenthesis.
type paren struct {
	call bool   // a function's or an aggregation's
	fn   string // the function's name
	// strs is how many strings are written in it, not in a call within it,
	// and first the first two. All of them, copied from each level to the
	// one around it, took hundreds of MiB (security review of the v0.11
	// fixes, finding 23).
	strs  int
	first [2]string
	// label is the longest label value the calls within it may make.
	label int64
}

// add adds a string written in the parenthesis.
func (p *paren) add(s string) {
	if p.strs < len(p.first) {
		p.first[p.strs] = s
	}
	p.strs++
}

// addAll adds the strings of a parenthesis within p.
func (p *paren) addAll(in paren) {
	for _, s := range in.first[:min(in.strs, len(in.first))] {
		p.add(s)
	}
	p.strs += max(0, in.strs-len(in.first))
}

// labelBytes is the longest label value the parenthesis may make, when
// the values it reads are labelBytes long: label_replace writes its
// replacement, with the value for each $, and label_join every label it
// names, one after another.
func (p paren) labelBytes() int64 {
	in := max(p.label, labelBytes)
	switch {
	case p.fn == "label_replace" && p.strs > 1:
		return max(in, int64(len(p.first[1]))+int64(strings.Count(p.first[1], "$"))*in)
	case p.fn == "label_join" && p.strs > 2:
		return max(in, int64(p.strs-2)*(in+int64(len(p.first[1]))))
	}
	return p.label
}

type tokKind int

const (
	tokEOF tokKind = iota
	tokError
	tokIdent
	tokString
	tokLBrace
	tokRBrace
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokComma
	tokOp // = != =~ !~
	tokColon
	tokAt
	tokNumber // or a duration
	tokOther
)

type token struct {
	kind tokKind
	text string // an identifier, a string's value, a number, an operator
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
			// exponent.
			j := l.i
			for l.i < len(l.s) && (isIdentChar(l.s[l.i]) || l.s[l.i] == '.') {
				l.i++
			}
			return token{kind: tokNumber, text: l.s[j:l.i]}
		default:
			l.i++
			switch c {
			case '{':
				return token{kind: tokLBrace}
			case '}':
				return token{kind: tokRBrace}
			case '(':
				return token{kind: tokLParen}
			case ')':
				return token{kind: tokRParen}
			case '[':
				return token{kind: tokLBracket}
			case ']':
				return token{kind: tokRBracket}
			case ',':
				return token{kind: tokComma}
			case ':':
				return token{kind: tokColon}
			case '@':
				return token{kind: tokAt}
			case '=', '!':
				op := string(c)
				if l.i < len(l.s) && (l.s[l.i] == '=' || l.s[l.i] == '~') {
					op += string(l.s[l.i])
					l.i++
				}
				return token{kind: tokOp, text: op}
			}
			return token{kind: tokOther, text: string(c)}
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

// maxTriedRegex is the longest regex namesSome compiles, in bytes.
const maxTriedRegex = 256

type selectorError struct{}

func (selectorError) Error() string { return "a selector the check cannot read" }

var errSelector = selectorError{}

// namesSome says whether a __name__ matcher narrows the selector to some
// metrics: = does, != and !~ never do, =~ does unless its regex matches
// every name. A regex that does not compile is left to Prometheus. Only a
// short one without a counted repetition or an escape is tried: compiling
// x{1000} written 2,300 times takes hundreds of MiB of the server's memory,
// before any of the reader's limits (security review of the v0.11 fixes,
// finding 15), and a class such as \pL is large too. Any other is taken to
// name some, and the count of its series decides.
func namesSome(op, v string) bool {
	switch op {
	case "=":
		return true
	case "=~":
		if len(v) > maxTriedRegex || strings.ContainsAny(v, `{\`) {
			return true
		}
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

// brackets is a range ([5m]) or a subquery ([1h:1m]).
type brackets struct {
	rng time.Duration
	// res is a subquery's resolution; 0 without one, which Prometheus
	// evaluates at its evaluation interval.
	res time.Duration
	sub bool // a subquery, or a bracket with a comment, which may hide one
	ok  bool // false: a duration it does not know, or an expression of them
	// open: no "]" follows.
	open bool
}

// bracket reads a range or a subquery after its "[".
func (l *lexer) bracket() brackets {
	start := l.i
	end := strings.IndexByte(l.s[l.i:], ']')
	if end < 0 {
		return brackets{open: true}
	}
	body := strings.TrimSpace(l.s[start : start+end])
	l.i = start + end + 1
	if strings.IndexByte(body, '#') >= 0 {
		return brackets{sub: true}
	}
	r, s, sub := strings.Cut(body, ":")
	b := brackets{sub: sub}
	b.rng, b.ok = promDuration(strings.TrimSpace(r))
	if s = strings.TrimSpace(s); b.ok && s != "" {
		b.res, b.ok = promDuration(s)
	}
	return b
}

// maxDuration is the longest duration read; a longer one counts as this,
// so that no sum of them overflows.
const maxDuration = 100 * 365 * 24 * time.Hour

var durationUnits = map[string]time.Duration{"ms": time.Millisecond, "s": time.Second, "m": time.Minute, "h": time.Hour,
	"d": 24 * time.Hour, "w": 7 * 24 * time.Hour, "y": 365 * 24 * time.Hour}

// promDuration reads a PromQL duration such as 1h30m, or decimal seconds.
func promDuration(s string) (time.Duration, bool) {
	if s == "" {
		return 0, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if !(f >= 0) {
			return 0, false
		}
		return time.Duration(min(f*float64(time.Second), float64(maxDuration))), true
	}
	d := 0.0
	for s != "" {
		rest := strings.TrimLeft(s, "0123456789")
		n, err := strconv.ParseInt(s[:len(s)-len(rest)], 10, 64)
		if err != nil || n > 1e9 {
			return 0, false
		}
		next := strings.TrimLeft(rest, "abcdefghijklmnopqrstuvwxyz")
		unit, ok := durationUnits[rest[:len(rest)-len(next)]]
		if !ok {
			return 0, false
		}
		d += float64(n) * float64(unit)
		s = next
	}
	return time.Duration(min(d, float64(maxDuration))), true
}
