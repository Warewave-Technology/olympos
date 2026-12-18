package nats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// Paths and bounds of one collection (SPEC §21.4).
const (
	// jszFull is the /jsz read of every pod.
	jszFull = "/jsz?accounts=true&streams=true&consumers=true&config=true"
	// ConnzPage is the page size of /connz.
	ConnzPage = 256
	// MaxConnzPages bounds the pages read per account and pod.
	MaxConnzPages = 20
	// maxErrs bounds the failed reads a node lists.
	maxErrs = 32
	// connzClosed reads the newest closed connections (NATS sorts by stop
	// time, newest first), only on a server that counts slow consumers:
	// the slow-consumer rule names the clients it closed.
	connzClosed = "/connz?state=closed&sort=stop&limit=64"
)

// podResult is what one pod answered.
type podResult struct {
	pod string
	// b is the collection's budget (nil: none); bytes what this pod's
	// answers counted against it.
	b     *budget
	bytes int64
	// down: the pod did not answer /varz, so nothing else was read.
	down error
	varz *varz
	// health is nil when /healthz could not be read.
	health   *healthz
	routez   *routez
	gatewayz *gatewayz
	leafz    *leafz
	jsz      *jsz
	accounts *accountz
	accstatz *accstatz
	conns    []acctConn
	// closed are the newest closed connections, read only when /varz
	// counts slow consumers.
	closed []closedInfo
	// connsTotal is how many connections the pod reported in the accounts
	// it was asked about, read or not.
	connsTotal int
	// errs lists what could not be read, for the node's details.
	errs []string
	// cut says what the reads that failed left out of the snapshot
	// (Snapshot.Truncated), and unread names those reads, for the node's
	// error. A read the collection's budget stopped is not here: the
	// budget says so itself (budget.notes).
	cut    []cutLine
	unread []string
}

// cutLine is a line of Snapshot.Truncated and what it may have left out.
type cutLine struct {
	cut  queues.Cut
	line string
}

type acctConn struct {
	account string
	connInfo
}

// readPod reads one pod: /varz first (a pod that does not answer it is
// down and nothing else is asked), then the rest. A read that fails is
// recorded and the others go on.
func readPod(ctx context.Context, m queues.Monitor, pod string, b *budget) *podResult {
	r := &podResult{pod: pod, b: b}
	pm, err := m.Pod(ctx, pod)
	if err != nil {
		r.down = err
		return r
	}
	defer pm.Close()

	var v varz
	if err := getJSON(ctx, pm, "/varz", &v); err != nil {
		r.down = err
		return r
	}
	v.cut()
	r.varz = &v

	// /healthz answers 503 with a JSON body when the server is not healthy.
	if resp, err := pm.Get(ctx, "/healthz"); err != nil {
		r.fail("/healthz", err)
	} else if !resp.JSON || (resp.Status != 200 && resp.Status != 503) {
		r.fail("/healthz", statusError(resp))
	} else {
		var h healthz
		if err := json.Unmarshal(resp.Body, &h); err != nil {
			r.fail("/healthz", errBadJSON)
		} else {
			h.Status, h.Error = strings.Clone(clean(h.Status, 64)), strings.Clone(clean(h.Error, 200))
			r.health = &h
		}
	}

	r.routez = readInto[routez](ctx, pm, r, "/routez")
	r.gatewayz = readInto[gatewayz](ctx, pm, r, "/gatewayz")
	r.leafz = readInto[leafz](ctx, pm, r, "/leafz")
	if r.accounts, err = read[accountz](ctx, pm, r, "/accountz"); err != nil {
		// Connections are read per account (readConnz): none is read.
		r.leftOut(connsLeftOut, "/accountz", nil, err)
	}
	r.accstatz = readInto[accstatz](ctx, pm, r, "/accstatz")
	r.jsz = readJSZ(ctx, pm, r)
	readConnz(ctx, pm, r)
	if v.SlowConsumers > 0 {
		if c := readInto[closedConnz](ctx, pm, r, connzClosed); c != nil {
			r.closed = c.Connections.Items
		}
	}
	return r
}

func (r *podResult) fail(path string, err error) {
	r.note(path + ": " + errText(err))
}

// leftOut records that the reads paths of this pod failed with err and so
// left what out of the snapshot: the snapshot is cut, as by a limit, and
// the findings about what may be missing stay as they were
// (queues.Diagnose). what is one of jszLeftOut and connsLeftOut, and
// accounts the accounts concerned (none: all of them).
func (r *podResult) leftOut(what leftOutWhat, path string, accounts []string, err error) {
	if errors.Is(err, errBudget) {
		return
	}
	in := ""
	if len(accounts) > 0 {
		in = " for " + accountsText(accounts)
	}
	said := fmt.Sprintf("%s did not give %s%s (%s)", r.pod, path, in, whyText(err))
	if errors.Is(err, errRefusedName) {
		said = fmt.Sprintf("%s cannot be asked for %s%s (%s)", r.pod, path, in, whyText(err))
	}
	c := what.cut
	c.Accounts = accounts
	r.cut = append(r.cut, cutLine{c, fmt.Sprintf(what.text, said)})
	r.unread = append(r.unread, path+in)
}

// accountsText names accounts in a note: "account A", or "3 accounts (A,
// B, C)", at most 3 named.
func accountsText(accs []string) string {
	if len(accs) == 1 {
		return "account " + clean(accs[0], 64)
	}
	shown := make([]string, 0, 3)
	for _, a := range accs[:min(len(accs), 3)] {
		shown = append(shown, clean(a, 64))
	}
	names := strings.Join(shown, ", ")
	if len(accs) > 3 {
		names += fmt.Sprintf(" and %d more", len(accs)-3)
	}
	return fmt.Sprintf("%d accounts (%s)", len(accs), names)
}

// whyText says in a note why a read failed: the agent's 8 MiB answer cap
// in its own words, any other error as it was.
func whyText(err error) string {
	if errors.Is(err, queues.ErrMonitorFailed) && strings.Contains(err.Error(), "over 8 MiB") {
		return "the answer is over the agent's 8 MiB cap"
	}
	return clean(err.Error(), 120)
}

// note adds a line to the node's errors, at most maxErrs of them.
func (r *podResult) note(line string) {
	switch {
	case len(r.errs) < maxErrs:
		r.errs = append(r.errs, clean(line, 300))
	case len(r.errs) == maxErrs:
		r.errs = append(r.errs, "more reads failed")
	}
}

func readInto[T any](ctx context.Context, pm queues.PodMonitor, r *podResult, path string) *T {
	v, _ := read[T](ctx, pm, r, path)
	return v
}

// read reads path into a T; nil and the error, recorded in the node's
// errors, when it could not.
func read[T any](ctx context.Context, pm queues.PodMonitor, r *podResult, path string) (*T, error) {
	var v T
	err := r.get(ctx, pm, path, func(b []byte) error { return json.Unmarshal(b, &v) })
	if err == nil {
		err = r.kept(&v)
	}
	if err != nil {
		r.fail(path, err)
		return nil, err
	}
	return &v, nil
}

// leftOutWhat is what a failed read leaves out (podResult.leftOut): a
// sentence about the server, %s standing for what it did not give, and the
// cut.
type leftOutWhat struct {
	text string
	cut  queues.Cut
}

var (
	jszLeftOut   = leftOutWhat{"streams and consumers: %s; the ones no other server lists are left out", queues.CutStreams}
	connsLeftOut = leftOutWhat{"connections: %s; what it would have listed is left out", queues.CutConnections}
)

// errRefusedName: an account /accountz lists under a name the agent does
// not ask about (podResult.leftOut).
var errRefusedName = errors.New("the agent asks only about account names of printable ASCII without spaces, * or >")

// errBudget: the collection's bytes budget is spent (budget).
var errBudget = errors.New("not read: the collection read as much as it may")

// get reads path within the collection's bytes budget and decodes the
// answer with decode.
func (r *podResult) get(ctx context.Context, pm queues.PodMonitor, path string, decode func([]byte) error) error {
	if r.b.spent(r) {
		return errBudget
	}
	resp, err := pm.Get(ctx, path)
	if err != nil {
		return err
	}
	if !r.b.charge(r, len(resp.Body)) {
		return errBudget
	}
	if resp.Status != 200 || !resp.JSON {
		return statusError(resp)
	}
	if err := decode(resp.Body); err != nil {
		return errBadJSON
	}
	return nil
}

// kept counts what a read keeps once decoded; errBudget when the
// collection or the server holds all it may (the caller drops it).
func (r *podResult) kept(v any) error {
	if r.b.keep(heldSize(v)) {
		return nil
	}
	return errBudget
}

// readJSZ reads /jsz with every stream and consumer. When the agent could
// not read it (an answer over 8 MiB, most likely), it reads it again one
// account at a time, until the bytes budget is spent. Only the streams and
// consumers the limits allow are decoded (decodeJSZ). What it could not
// read, an account whose answer is over the agent's cap too say, cuts the
// snapshot (podResult.leftOut).
func readJSZ(ctx context.Context, pm queues.PodMonitor, r *podResult) *jsz {
	var j *jsz
	decode := func(b []byte) (err error) {
		j, err = decodeJSZ(b, r.b)
		return err
	}
	read := func(path string) error {
		err := r.get(ctx, pm, path, decode)
		if err == nil {
			err = r.kept(j)
		}
		return err
	}
	err := read(jszFull)
	if err == nil {
		return j
	}
	if !errors.Is(err, queues.ErrMonitorFailed) || r.accounts == nil {
		r.fail("/jsz", err)
		r.leftOut(jszLeftOut, "/jsz", nil, err)
		return nil
	}
	var out *jsz
	var failed []string
	var why error
	names, refused := accountNames(r)
	if len(refused) > 0 {
		// Their streams and consumers cannot be asked for one account at
		// a time (docs/security-review-v0.9.md finding 19).
		r.leftOut(jszLeftOut, "/jsz", refused, errRefusedName)
	}
	for _, acc := range names {
		q := url.Values{"acc": {acc}, "streams": {"true"}, "consumers": {"true"}, "config": {"true"}}
		if err := read("/jsz?" + q.Encode()); err != nil {
			r.fail("/jsz?acc="+acc, err)
			if errors.Is(err, errBudget) {
				break
			}
			failed = append(failed, acc)
			if why == nil {
				why = err
			}
			continue
		}
		if out == nil {
			out = j
			continue
		}
		out.Accounts = append(out.Accounts, j.Accounts...)
	}
	if len(failed) > 0 {
		r.leftOut(jszLeftOut, "/jsz", failed, why)
	}
	if out == nil {
		r.fail("/jsz", err)
	}
	return out
}

// accountNames are the accounts /accountz lists that the agent may ask
// about, sorted, at most Limits.Accounts, and those it may not: refused
// names a name it would refuse, at most maxRefused (the cut names them;
// accountsText cleans them for the note).
func accountNames(r *podResult) (names, refused []string) {
	if r.accounts == nil {
		return nil, nil
	}
	names = make([]string, 0, len(r.accounts.Accounts.Items))
	for _, n := range r.accounts.Accounts.Items {
		switch {
		case validAccount(n):
			names = append(names, n)
		case len(refused) < maxRefused:
			refused = append(refused, strings.Clone(n[:min(len(n), 1024)]))
		}
	}
	sort.Strings(names)
	names = slices.Compact(names)
	lim := queues.DefaultMaxAccounts
	if r.b != nil {
		lim = r.b.lim.Accounts
		r.b.listed(max(len(names), r.accounts.Accounts.Total))
	}
	if len(names) > lim {
		names = names[:lim]
	}
	return names, refused
}

// maxRefused is how many refused account names a pod's note keeps.
const maxRefused = 100

// validAccount: an account name the agent's allowlist accepts in acc
// (1–255 printable ASCII characters without spaces, * or >).
func validAccount(s string) bool {
	if s == "" || len(s) > maxName {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c > '~' || c == '*' || c == '>' {
			return false
		}
	}
	return true
}

// readConnz pages through /connz once per account (without auth, /connz
// does not say which account a connection is in). An account that /accstatz
// shows without connections on this pod is skipped; without /accstatz every
// account is read.
func readConnz(ctx context.Context, pm queues.PodMonitor, r *podResult) {
	var withConns map[string]bool
	if r.accstatz != nil {
		withConns = map[string]bool{}
		for _, a := range r.accstatz.Accounts.Items {
			if a.Conns > 0 {
				withConns[a.Account] = true
			}
		}
	}
	var failed []string
	var why error
	defer func() {
		if len(failed) > 0 {
			r.leftOut(connsLeftOut, "/connz", failed, why)
		}
	}()
	names, refused := accountNames(r)
	if len(refused) > 0 {
		r.leftOut(connsLeftOut, "/connz", refused, errRefusedName)
	}
	for _, acc := range names {
		if withConns != nil && !withConns[acc] {
			continue
		}
		for page, offset := 0, 0; page < MaxConnzPages; page++ {
			if r.b != nil && !r.b.connsLeft() {
				return
			}
			q := "/connz?acc=" + url.QueryEscape(acc) + "&subs=detail&limit=" + strconv.Itoa(ConnzPage)
			if offset > 0 {
				q += "&offset=" + strconv.Itoa(offset)
			}
			var c connz
			if err := r.get(ctx, pm, q, func(b []byte) error { return json.Unmarshal(b, &c) }); err != nil {
				r.fail("/connz?acc="+acc, err)
				if errors.Is(err, errBudget) {
					return
				}
				failed = append(failed, acc)
				if why == nil {
					why = err
				}
				break
			}
			if page == 0 {
				r.connsTotal += max(c.Total, 0)
			}
			cs := c.Connections.Items
			if r.b != nil {
				cs = cs[:r.b.takeConns(len(cs))]
				if err := r.kept(cs); err != nil {
					r.fail("/connz?acc="+acc, err)
					return
				}
			}
			for _, ci := range cs {
				r.conns = append(r.conns, acctConn{account: acc, connInfo: ci})
			}
			offset += len(c.Connections.Items)
			if len(c.Connections.Items) == 0 || offset >= c.Total || c.Connections.Total > ConnzPage {
				break
			}
			if page == MaxConnzPages-1 {
				r.note(fmt.Sprintf("/connz?acc=%s: %d connections, only the first %d read", acc, c.Total, offset))
				r.cut = append(r.cut, cutLine{queues.CutConnections, fmt.Sprintf("connections: %s lists %s in account %s; the first %s were read",
					r.pod, thousands(c.Total), acc, thousands(offset))})
			}
		}
	}
}

var errBadJSON = errors.New("the answer is not the expected JSON")

func getJSON(ctx context.Context, pm queues.PodMonitor, path string, v any) error {
	resp, err := pm.Get(ctx, path)
	if err != nil {
		return err
	}
	if resp.Status != 200 || !resp.JSON {
		return statusError(resp)
	}
	if err := json.Unmarshal(resp.Body, v); err != nil {
		return errBadJSON
	}
	return nil
}

// statusError is a non-200 answer of NATS, with the start of its text
// (NATS answers 400 with a short plain-text reason).
func statusError(resp queues.Response) error {
	msg := ""
	if !resp.JSON {
		msg = clean(string(resp.Body), 120)
	}
	if msg == "" {
		return fmt.Errorf("HTTP %d", resp.Status)
	}
	return fmt.Errorf("HTTP %d: %s", resp.Status, msg)
}

// errText is the text of a read error kept in a snapshot.
func errText(err error) string { return clean(err.Error(), 200) }
