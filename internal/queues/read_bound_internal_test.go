package queues

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// When every snapshot read of the server is taken and none frees up in
// time, a page answers 503 with Retry-After without reading anything; once
// one frees up, it is served (docs/security-review-v0.9.md finding 13).
func TestSnapshotReadsBusy(t *testing.T) {
	defer SetSlotTimes(50*time.Millisecond, SnapshotWriteTimeout)()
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
	readWait.Store(int64(5 * time.Second))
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
	defer SetSlotTimes(SnapshotReadWait, 200*time.Millisecond)()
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

// A stream's page keeps each consumer's filter subjects as the JSON they
// were stored as, and refuses what is not an array of strings, as a
// []string did (docs/security-review-v0.9.md finding 30).
func TestRawSubjects(t *testing.T) {
	for in, want := range map[string]string{
		`null`:                   `[]`,
		`[]`:                     `[]`,
		` [ ] `:                  `[]`,
		`["a"]`:                  `["a"]`,
		`["","",""]`:             `["","",""]`,
		`[ "a" , "b\"]" ,"c\\"]`: `["a","b\"]","c\\"]`,
		`["<>","orders.>"]`:      `["<>","orders.>"]`,
		`["x.\"y\",\"z\"", "w"]`: `["x.\"y\",\"z\"","w"]`,
		`["a",1]`:                ``,
		`[1]`:                    ``,
		`["a",null]`:             ``,
		`[["a"]]`:                ``,
		`{"a":"b"}`:              ``,
		`"a"`:                    ``,
		`["a",{"b":"c"}]`:        ``,
		`["a"]` + "\n":           `["a"]`,
	} {
		var x struct {
			F rawSubjects `json:"f"`
		}
		err := json.Unmarshal([]byte(`{"f":`+in+`}`), &x)
		if want == "" {
			if err == nil {
				t.Errorf("%s: accepted", in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		var y []string
		if err := json.Unmarshal([]byte(in), &y); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		// As the page writes it (writeArray): without HTML escaping.
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(x.F); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		out := bytes.TrimSpace(buf.Bytes())
		var z []string
		if err := json.Unmarshal(out, &z); err != nil || string(out) != want || len(z) != len(y) || !slices.Equal(z, y) && len(y) > 0 {
			t.Errorf("%s: wrote %s, want %s", in, out, want)
		}
	}
}
