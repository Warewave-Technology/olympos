package nats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"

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
	// maxAccounts bounds the accounts read per pod.
	maxAccounts = 1000
	// connzClosed reads the newest closed connections (NATS sorts by stop
	// time, newest first), only on a server that counts slow consumers:
	// the slow-consumer rule names the clients it closed.
	connzClosed = "/connz?state=closed&sort=stop&limit=64"
)

// podResult is what one pod answered.
type podResult struct {
	pod string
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
}

type acctConn struct {
	account string
	connInfo
}

// readPod reads one pod: /varz first (a pod that does not answer it is
// down and nothing else is asked), then the rest. A read that fails is
// recorded and the others go on.
func readPod(ctx context.Context, m queues.Monitor, pod string) *podResult {
	r := &podResult{pod: pod}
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
			r.health = &h
		}
	}

	r.routez = readInto[routez](ctx, pm, r, "/routez")
	r.gatewayz = readInto[gatewayz](ctx, pm, r, "/gatewayz")
	r.leafz = readInto[leafz](ctx, pm, r, "/leafz")
	r.accounts = readInto[accountz](ctx, pm, r, "/accountz")
	r.accstatz = readInto[accstatz](ctx, pm, r, "/accstatz")
	r.jsz = readJSZ(ctx, pm, r)
	readConnz(ctx, pm, r)
	if v.SlowConsumers > 0 {
		if c := readInto[closedConnz](ctx, pm, r, connzClosed); c != nil {
			r.closed = c.Connections
		}
	}
	return r
}

func (r *podResult) fail(path string, err error) {
	r.errs = append(r.errs, path+": "+errText(err))
}

func readInto[T any](ctx context.Context, pm queues.PodMonitor, r *podResult, path string) *T {
	var v T
	if err := getJSON(ctx, pm, path, &v); err != nil {
		r.fail(path, err)
		return nil
	}
	return &v
}

// readJSZ reads /jsz with every stream and consumer. When the agent could
// not read it (an answer over 8 MiB, most likely), it reads it again one
// account at a time.
func readJSZ(ctx context.Context, pm queues.PodMonitor, r *podResult) *jsz {
	var j jsz
	err := getJSON(ctx, pm, jszFull, &j)
	if err == nil {
		return &j
	}
	if !errors.Is(err, queues.ErrMonitorFailed) || r.accounts == nil {
		r.fail("/jsz", err)
		return nil
	}
	var out *jsz
	for _, acc := range accountNames(r) {
		var a jsz
		q := url.Values{"acc": {acc}, "streams": {"true"}, "consumers": {"true"}, "config": {"true"}}
		if err := getJSON(ctx, pm, "/jsz?"+q.Encode(), &a); err != nil {
			r.fail("/jsz?acc="+acc, err)
			continue
		}
		if out == nil {
			out = &a
			continue
		}
		out.Accounts = append(out.Accounts, a.Accounts...)
	}
	if out == nil {
		r.fail("/jsz", err)
	}
	return out
}

// accountNames are the accounts /accountz lists, sorted, at most
// maxAccounts.
func accountNames(r *podResult) []string {
	if r.accounts == nil {
		return nil
	}
	names := append([]string(nil), r.accounts.Accounts...)
	sort.Strings(names)
	if len(names) > maxAccounts {
		r.errs = append(r.errs, fmt.Sprintf("/accountz: %d accounts, only the first %d read", len(names), maxAccounts))
		names = names[:maxAccounts]
	}
	return names
}

// readConnz pages through /connz once per account (without auth, /connz
// does not say which account a connection is in). An account that /accstatz
// shows without connections on this pod is skipped; without /accstatz every
// account is read.
func readConnz(ctx context.Context, pm queues.PodMonitor, r *podResult) {
	var withConns map[string]bool
	if r.accstatz != nil {
		withConns = map[string]bool{}
		for _, a := range r.accstatz.Accounts {
			if a.Conns > 0 {
				withConns[a.Account] = true
			}
		}
	}
	for _, acc := range accountNames(r) {
		if withConns != nil && !withConns[acc] {
			continue
		}
		for page, offset := 0, 0; page < MaxConnzPages; page++ {
			q := "/connz?acc=" + url.QueryEscape(acc) + "&subs=detail&limit=" + strconv.Itoa(ConnzPage)
			if offset > 0 {
				q += "&offset=" + strconv.Itoa(offset)
			}
			var c connz
			if err := getJSON(ctx, pm, q, &c); err != nil {
				r.fail("/connz?acc="+acc, err)
				break
			}
			if page == 0 {
				r.connsTotal += c.Total
			}
			for _, ci := range c.Connections {
				r.conns = append(r.conns, acctConn{account: acc, connInfo: ci})
			}
			offset += len(c.Connections)
			if len(c.Connections) == 0 || offset >= c.Total {
				break
			}
			if page == MaxConnzPages-1 {
				r.errs = append(r.errs, fmt.Sprintf("/connz?acc=%s: %d connections, only the first %d read", acc, c.Total, offset))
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
