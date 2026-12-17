package queues

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// When every snapshot read of the server is taken and none frees up in
// time, a page answers 503 with Retry-After without reading anything; once
// one frees up, it is served (docs/security-review-v0.9.md finding 13).
func TestSnapshotReadsBusy(t *testing.T) {
	defer func(w time.Duration) { readWait = w }(readWait)
	readWait = 50 * time.Millisecond
	served := 0
	h := snapshotRead(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served++
	}))
	for range MaxSnapshotReads {
		snapshotReads <- struct{}{}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/clusters", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "2" || served != 0 {
		t.Fatalf("busy: %d, Retry-After %q, served %d", rec.Code, rec.Header().Get("Retry-After"), served)
	}
	// One frees up while the request waits.
	go func() {
		time.Sleep(10 * time.Millisecond)
		<-snapshotReads
	}()
	readWait = 5 * time.Second
	for range MaxSnapshotReads - 1 {
		defer func() { <-snapshotReads }()
	}
	// The others stay taken: this request gets the one that was freed.
	rec = httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/clusters", nil))
	}()
	<-done
	if rec.Code != http.StatusOK || served != 1 || len(snapshotReads) != MaxSnapshotReads-1 {
		t.Fatalf("freed: %d, served %d, %d reads under way", rec.Code, served, len(snapshotReads))
	}
}

// A client that does not read its answer keeps its slot at most
// SnapshotWriteTimeout: the write fails then and the slot is freed.
func TestSnapshotReadsSlowClient(t *testing.T) {
	defer func(w time.Duration) { writeTimeout = w }(writeTimeout)
	writeTimeout = 200 * time.Millisecond
	done := make(chan error, 1)
	srv := httptest.NewServer(snapshotRead(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := bytes.Repeat([]byte("x"), 1<<20)
		var err error
		for range 256 { // far more than the socket buffers hold
			if _, err = w.Write(chunk); err != nil {
				break
			}
		}
		done <- err
	})))
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET /clusters HTTP/1.1\r\nHost: x\r\n\r\n") // and never read
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("256 MiB written to a client that reads nothing")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the handler still writes after 10 s")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(snapshotReads) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d slots still taken", len(snapshotReads))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
