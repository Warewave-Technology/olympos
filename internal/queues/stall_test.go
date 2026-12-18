package queues_test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// stallingListener's connections stand for clients that never read their
// answers, whatever the kernel's socket buffers would take: after the first
// 64 KiB, a write blocks until the connection's write deadline passes
// (os.ErrDeadlineExceeded, as a socket's would) or the connection closes.
type stallingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []*stallingConn
	// blocked counts the writes blocked now.
	blocked atomic.Int32
}

func (l *stallingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	sc := &stallingConn{Conn: c, closed: make(chan struct{}), changed: make(chan struct{}, 1), blocked: &l.blocked}
	l.mu.Lock()
	l.conns = append(l.conns, sc)
	l.mu.Unlock()
	return sc, nil
}

// closeAll closes the connections, which unblocks their writes (the
// client hangs up).
func (l *stallingListener) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
}

type stallingConn struct {
	net.Conn
	mu       sync.Mutex
	written  int
	deadline time.Time
	closed   chan struct{}
	once     sync.Once
	changed  chan struct{}
	blocked  *atomic.Int32
}

func (c *stallingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	select {
	case c.changed <- struct{}{}:
	default:
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *stallingConn) SetDeadline(t time.Time) error {
	_ = c.SetWriteDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *stallingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *stallingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.written += len(b)
	stall := c.written > 64<<10
	c.mu.Unlock()
	if !stall {
		return c.Conn.Write(b)
	}
	c.blocked.Add(1)
	defer c.blocked.Add(-1)
	for {
		c.mu.Lock()
		d := c.deadline
		c.mu.Unlock()
		var expired <-chan time.Time
		if !d.IsZero() {
			if time.Until(d) <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			tm := time.NewTimer(time.Until(d))
			defer tm.Stop()
			expired = tm.C
		}
		select {
		case <-expired:
			return 0, os.ErrDeadlineExceeded
		case <-c.closed:
			return 0, net.ErrClosed
		case <-c.changed:
		}
	}
}

// TestSlotFreedByTheWriteDeadline (docs/security-review-v0.9.md finding
// 18): a request that holds a snapshot read slot (holdSlot, as the pages
// and the subject lookup take theirs) and writes to a client that reads
// nothing gives the slot back once the write deadline passes.
func TestSlotFreedByTheWriteDeadline(t *testing.T) {
	const deadline = 300 * time.Millisecond
	defer queues.SetSlotTimes(queues.SnapshotReadWait, deadline)()
	wrote := make(chan error, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release, ok := queues.HoldSlot(w, r)
		if !ok {
			wrote <- nil
			return
		}
		defer release()
		_, err := w.Write([]byte(strings.Repeat("x", 1<<20)))
		if err == nil {
			err = http.NewResponseController(w).Flush()
		}
		wrote <- err
	}))
	ln := &stallingListener{Listener: srv.Listener}
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	defer ln.closeAll()
	go func() {
		resp, err := http.Get(srv.URL)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
	start := time.Now()
	for queues.SnapshotReadsTaken() != 1 {
		if time.Since(start) > time.Minute {
			t.Fatal("the request never took a slot")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-wrote:
		if err == nil {
			t.Fatal("1 MiB written to a client that reads nothing")
		}
		t.Logf("the write ended after %s: %v", time.Since(start).Round(10*time.Millisecond), err)
	case <-time.After(deadline + 10*time.Second):
		t.Fatal("the write still blocks after its deadline")
	}
	for queues.SnapshotReadsTaken() != 0 {
		if time.Since(start) > deadline+10*time.Second {
			t.Fatal("the slot is still taken after the write failed")
		}
		time.Sleep(time.Millisecond)
	}
}
