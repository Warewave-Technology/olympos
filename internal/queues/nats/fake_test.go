package nats

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// golden serves one pod's golden answers by the requests.tsv of its
// directory, matching the path and the query in any order.
type golden struct {
	dir   string
	files map[string]goldenEntry
	// over answers a request first: a response, or an error.
	over map[string]any
}

type goldenEntry struct {
	status int
	file   string
}

func normalize(pathQuery string) string {
	u, err := url.Parse(pathQuery)
	if err != nil {
		return pathQuery
	}
	if q := u.Query().Encode(); q != "" {
		return u.Path + "?" + q
	}
	return u.Path
}

func loadGolden(t *testing.T, dir string) *golden {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "requests.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	g := &golden{dir: dir, files: map[string]goldenEntry{}, over: map[string]any{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) != 4 {
			continue
		}
		st, _ := strconv.Atoi(parts[2])
		g.files[normalize(parts[1])] = goldenEntry{status: st, file: parts[3]}
		// The capture asked /connz?state=closed without sort and limit;
		// the provider asks for the newest 64 by stop time.
		if parts[1] == "/connz?state=closed" {
			g.files[normalize(connzClosed)] = goldenEntry{status: st, file: parts[3]}
		}
	}
	return g
}

func (g *golden) get(pathQuery string) (queues.Response, error) {
	k := normalize(pathQuery)
	if o, ok := g.over[k]; ok {
		switch v := o.(type) {
		case error:
			return queues.Response{}, v
		case queues.Response:
			return v, nil
		case string:
			b, err := os.ReadFile(filepath.Join(g.dir, v))
			if err != nil {
				return queues.Response{}, err
			}
			return queues.Response{Status: 200, JSON: true, Body: b}, nil
		}
	}
	e, ok := g.files[k]
	if !ok {
		return queues.Response{Status: 404, Body: []byte("not in the golden set")}, nil
	}
	b, err := os.ReadFile(filepath.Join(g.dir, e.file))
	if err != nil {
		return queues.Response{}, err
	}
	return queues.Response{Status: e.status, JSON: strings.HasSuffix(e.file, ".json"), Body: b}, nil
}

// fakeMonitor serves pods from golden directories; a pod without one does
// not answer. It records every request and checks the limit of 2 open pods.
type fakeMonitor struct {
	mu       sync.Mutex
	pods     map[string]*golden
	open     int
	maxOpen  int
	requests []string
	sem      chan struct{}
}

func newFake(pods map[string]*golden) *fakeMonitor {
	return &fakeMonitor{pods: pods, sem: make(chan struct{}, 2)}
}

type fakePod struct {
	m   *fakeMonitor
	pod string
	g   *golden
}

func (m *fakeMonitor) Pod(ctx context.Context, pod string) (queues.PodMonitor, error) {
	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.pods[pod]
	if g == nil {
		<-m.sem
		return nil, fmt.Errorf("tunnel: %w", queues.ErrMonitorFailed)
	}
	m.open++
	m.maxOpen = max(m.maxOpen, m.open)
	return &fakePod{m: m, pod: pod, g: g}, nil
}

func (p *fakePod) Get(_ context.Context, pathQuery string) (queues.Response, error) {
	p.m.mu.Lock()
	p.m.requests = append(p.m.requests, p.pod+" "+pathQuery)
	p.m.mu.Unlock()
	return p.g.get(pathQuery)
}

func (p *fakePod) Close() {
	p.m.mu.Lock()
	p.m.open--
	p.m.mu.Unlock()
	<-p.m.sem
}

const td = "testdata"

func cluster211(t *testing.T) map[string]*golden {
	return map[string]*golden{
		"n1": loadGolden(t, filepath.Join(td, "nats-2.11-cluster", "n1")),
		"n2": loadGolden(t, filepath.Join(td, "nats-2.11-cluster", "n2")),
		"n3": loadGolden(t, filepath.Join(td, "nats-2.11-cluster", "n3")),
	}
}

var errFailed = fmt.Errorf("agent: %w", queues.ErrMonitorFailed)

func strconvItoa(i int) string { return strconv.Itoa(i) }
