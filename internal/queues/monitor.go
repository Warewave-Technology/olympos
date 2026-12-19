package queues

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/gateway"
)

// Limits of a monitor read (SPEC §21.3). The agent enforces them; the
// server checks them again so that a wrong agent cannot make it wait or
// buffer more.
const (
	// MaxResponse is the largest answer read (8 MiB).
	MaxResponse = 8 << 20
	// RequestTimeout is a little over the agent's 10 s per request.
	RequestTimeout = 12 * time.Second
	// StallTimeout is how long the first answer of a pod that did not
	// answer its last read may take (its tunnel opened and /varz read):
	// a NATS server answers /varz at once, so 5 s is ample for one that
	// is back.
	StallTimeout = 5 * time.Second
	// StallWait is how long such a pod waits for the stall lane before it
	// is left unread this time.
	StallWait = 10 * time.Second
	// TunnelsPerCluster is how many monitor tunnels a collection holds
	// open at once (gateway.MaxQueueMonitors).
	TunnelsPerCluster = gateway.MaxQueueMonitors
	// LookupTunnelsPerCluster is how many of them subject lookups hold at
	// once: one, so the collector always has one left.
	LookupTunnelsPerCluster = 1
	// monitorHeader marks the agent's own answers (refused or failed).
	monitorHeader = "X-Olympos-Queue-Monitor"
)

// Dialer is the part of the gateway the collector uses.
type Dialer interface {
	Connected(clusterID uuid.UUID) bool
	DialQueueMonitor(ctx context.Context, clusterID uuid.UUID, queueID, pod string) (gateway.Conn, error)
}

// tunnelMonitor reads pods through Gateway.DialQueueMonitor: one tunnel per
// pod, in which every read of that pod is a request (HTTP/1.1 keep-alive).
// sem holds the Kubernetes cluster's tunnels: at most TunnelsPerCluster at
// once, shared by every NATS workload of that cluster (the agent and the
// gateway count per agent).
type tunnelMonitor struct {
	dialer  Dialer
	cluster uuid.UUID
	queueID string
	sem     chan struct{}
	// first, when set, is taken before sem (the lookups' share).
	first chan struct{}
	// stalls, when set, is the Kubernetes cluster's stall lane.
	stalls *stallLane
}

func newTunnelMonitor(d Dialer, cluster uuid.UUID, queueID string, sem chan struct{}, stalls *stallLane) *tunnelMonitor {
	return &tunnelMonitor{dialer: d, cluster: cluster, queueID: queueID, sem: sem, stalls: stalls}
}

// Pod waits for a free tunnel and returns a reader of pod. The tunnel opens
// with the first read. A pod that did not answer its last read goes
// through the stall lane first (stallLane).
func (m *tunnelMonitor) Pod(ctx context.Context, pod string) (PodMonitor, error) {
	key := m.queueID + "\x00" + pod
	stalled := m.stalls != nil && m.stalls.stalled(key)
	if stalled {
		ok, err := m.stalls.acquire(ctx, key)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: not read this time: its monitoring port did not answer the last read, and other pods of this "+
				"Kubernetes cluster that did not answer were being read", ErrMonitorFailed)
		}
	}
	unstall := func() {
		if stalled {
			m.stalls.release()
		}
	}
	if m.first != nil {
		select {
		case m.first <- struct{}{}:
		case <-ctx.Done():
			unstall()
			return nil, ctx.Err()
		}
	}
	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		if m.first != nil {
			<-m.first
		}
		unstall()
		return nil, ctx.Err()
	}
	tr := &http.Transport{
		// No proxy: the only way to the pod is the tunnel.
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return m.dial(ctx, pod)
		},
		MaxConnsPerHost:       1,
		MaxIdleConnsPerHost:   1,
		DisableCompression:    true,
		ResponseHeaderTimeout: requestTimeout(),
		IdleConnTimeout:       30 * time.Second,
	}
	p := &tunnelPod{tr: tr, client: &http.Client{
		Transport: tr,
		// The agent follows no redirect; neither does the server.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, release: func() {
		<-m.sem
		if m.first != nil {
			<-m.first
		}
		unstall()
	}}
	if m.stalls != nil {
		p.first, p.stalled = true, stalled
		p.answered = func(ok bool) { m.stalls.mark(key, !ok) }
	}
	return p, nil
}

// Retries of a tunnel that the gateway or the agent refuses as one too
// many. A tunnel this collection closed is counted until the agent's end of
// it has gone, a moment after the close: the next pod may come first.
const (
	dialRetries = 10
	dialBackoff = 100 * time.Millisecond
)

func (m *tunnelMonitor) dial(ctx context.Context, pod string) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		c, err := m.dialer.DialQueueMonitor(ctx, m.cluster, m.queueID, pod)
		if err == nil {
			return c, nil
		}
		if !tooMany(err) || attempt == dialRetries {
			return nil, fmt.Errorf("%w: the monitor tunnel did not open: %s", ErrMonitorFailed, failText(err))
		}
		select {
		case <-time.After(dialBackoff * time.Duration(attempt+1)):
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: the monitor tunnel did not open: %s", ErrMonitorFailed, failText(ctx.Err()))
		}
	}
}

// tooMany: the gateway or the agent refused the tunnel as one over its
// limit of monitor tunnels.
func tooMany(err error) bool {
	return errors.Is(err, gateway.ErrTooManyQueueMonitors) ||
		errors.Is(err, gateway.ErrTunnelRejected) && strings.Contains(err.Error(), "too many")
}

type tunnelPod struct {
	tr      *http.Transport
	client  *http.Client
	release func()
	// first: the next read is the pod's first (its tunnel opens with it);
	// stalled: the pod did not answer its last read; answered, when set,
	// is told whether the first read was answered.
	first, stalled bool
	answered       func(ok bool)
}

// Get sends one GET through the tunnel. The host name is a placeholder: the
// agent names the pod's address itself.
func (p *tunnelPod) Get(ctx context.Context, pathQuery string) (Response, error) {
	if !p.first || p.answered == nil {
		return p.get(ctx, pathQuery, requestTimeout())
	}
	// The first read says whether the pod answers: one that failed after
	// StallTimeout or more did not, and its next reads go through the
	// stall lane. A stalled pod's first read has StallTimeout only.
	p.first = false
	timeout := requestTimeout()
	if p.stalled {
		timeout = stallTimeout()
	}
	start := time.Now()
	resp, err := p.get(ctx, pathQuery, timeout)
	p.answered(err == nil || time.Since(start) < stallTimeout())
	if err != nil && p.stalled && time.Since(start) >= timeout {
		return resp, fmt.Errorf("%w: did not answer within %s, nor at its last read", ErrMonitorFailed, timeout)
	}
	return resp, err
}

func (p *tunnelPod) get(ctx context.Context, pathQuery string, timeout time.Duration) (Response, error) {
	if !strings.HasPrefix(pathQuery, "/") {
		return Response{}, errors.New("a monitor path starts with /")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://queue-monitor"+pathQuery, nil)
	if err != nil {
		return Response{}, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		// Without the request's URL, which names only the placeholder host.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if errors.Is(err, ErrMonitorFailed) {
			return Response{}, err
		}
		return Response{}, fmt.Errorf("%w: %s", ErrMonitorFailed, failText(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil {
		return Response{}, fmt.Errorf("%w: reading the answer: %s", ErrMonitorFailed, failText(err))
	}
	if len(body) > MaxResponse {
		return Response{}, fmt.Errorf("%w: the answer is over 8 MiB", ErrMonitorFailed)
	}
	switch resp.Header.Get(monitorHeader) {
	case "":
	case "refused":
		return Response{}, fmt.Errorf("%w (HTTP %d): %s", ErrMonitorRefused, resp.StatusCode, agentText(body))
	default:
		return Response{}, fmt.Errorf("%w (HTTP %d): %s", ErrMonitorFailed, resp.StatusCode, agentText(body))
	}
	ct := resp.Header.Get("Content-Type")
	return Response{Status: resp.StatusCode, JSON: strings.HasPrefix(ct, "application/json"), Body: body}, nil
}

func (p *tunnelPod) Close() {
	p.tr.CloseIdleConnections()
	p.release()
}

// agentText is the start of the agent's own answer, printable ASCII only.
func agentText(b []byte) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return ' '
		}
		return r
	}, string(b[:min(len(b), 160)]))
	return strings.TrimSpace(s)
}

// failText says why a read failed.
func failText(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, gateway.ErrAgentOffline):
		return "the agent is offline"
	case errors.Is(err, gateway.ErrTooManyQueueMonitors):
		return "too many monitor tunnels open"
	}
	return agentText([]byte(err.Error()))
}
