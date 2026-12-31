package ingest_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7/pkg/signer"

	"github.com/Warewave-Technology/olympos/internal/ingest"
)

// halfSent is a PUT whose client sent only the start of the body so far.
type halfSent struct {
	conn *net.TCPConn
}

// sendHalf sends a signed PUT with the length of body and its first sent
// bytes, and nothing after them.
func (e *env) sendHalf(t *testing.T, cred ingest.Credential, target, body string, sent int) *halfSent {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, e.srv.URL+target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Content-Sha256", hexSHA256(body))
	var raw bytes.Buffer
	if err := signer.SignV4(*req, cred.AccessKey, cred.Secret, "", testRegion).Write(&raw); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write(raw.Bytes()[:raw.Len()-len(body)+sent]); err != nil {
		t.Fatal(err)
	}
	return &halfSent{conn: conn.(*net.TCPConn)}
}

// lose ends the client's side of the connection in the middle of the body
// and returns the answer.
func (h *halfSent) lose(t *testing.T) reply {
	t.Helper()
	if err := h.conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(h.conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: string(b)}
}

// losePut is a PUT whose connection drops after sent bytes of body.
func (e *env) losePut(t *testing.T, cred ingest.Credential, target, body string, sent int) reply {
	t.Helper()
	return e.sendHalf(t, cred, target, body, sent).lose(t)
}

func (m *multipart) target(n int) string {
	return fmt.Sprintf("/olympos/%s?partNumber=%d&uploadId=%s", m.key, n, m.id)
}

// losePart is an UploadPart whose connection drops after sent bytes of body.
func (m *multipart) losePart(t *testing.T, n int, body string, sent int) {
	t.Helper()
	wantRefused(t, m.e.losePut(t, m.r.cred, m.target(n), body, sent), http.StatusBadRequest, "IncompleteBody")
}

// pattern is a body of n bytes in which no two places look alike.
func pattern(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "%08d", i)
	}
	return b.String()[:n]
}

// wantOneObject checks that the run stored key once, with body, and goes on.
func wantOneObject(t *testing.T, a *run, key, body string) {
	t.Helper()
	notStopped(t, a.s)
	want := []ingest.ObjectRecord{{Key: key, Size: int64(len(body)), SHA256: hexSHA256(body)}}
	if got := a.s.Objects(); !slices.Equal(got, want) {
		t.Fatalf("objects %+v, want %+v", got, want)
	}
	var whole []sinkPut
	for _, p := range a.sink.all() {
		if p.err == nil {
			whole = append(whole, p)
		}
	}
	if len(whole) != 1 || whole[0].key != key || string(whole[0].body) != body {
		t.Fatalf("the sink stored %d objects, or another body", len(whole))
	}
}

// TestHandlerLostPut: a PutObject whose connection drops in the middle of
// its body is dropped at the sink, and the run goes on: ClickHouse sends the
// PUT again (its first try gives up when no byte is taken for 1 s,
// s3_use_adaptive_timeouts), and that one is stored.
func TestHandlerLostPut(t *testing.T) {
	e := newEnv(t)
	body := pattern(300 << 10)
	for _, sent := range []int{0, 1, 100 << 10, len(body) - 1} {
		t.Run(fmt.Sprint(sent), func(t *testing.T) {
			a := e.backup(t)
			key := a.prefix + "data/small.bin"
			wantRefused(t, e.losePut(t, a.cred, "/olympos/"+key, body, sent), http.StatusBadRequest, "IncompleteBody")
			notStopped(t, a.s)
			first := a.sink.waitPuts(t, 1)[0]
			// io.ErrUnexpectedEOF would do harm there: S3 clients take it for
			// the end of a short body, and store what they have.
			if first.err == nil || errors.Is(first.err, io.ErrUnexpectedEOF) || errors.Is(first.err, io.EOF) {
				t.Fatalf("the sink got %v for the lost body", first.err)
			}
			wantStatus(t, e.do(t, a.cred, http.MethodPut, "/olympos/"+key, body), http.StatusOK)
			wantOneObject(t, a, key, body)
		})
	}
}

// TestHandlerLostRepeatedPut: a PutObject sent again for a stored object may
// lose its body too; nothing was to be written.
func TestHandlerLostRepeatedPut(t *testing.T) {
	e := newEnv(t)
	a := e.backup(t)
	key, body := a.prefix+"data/small.bin", pattern(100<<10)
	wantStatus(t, e.do(t, a.cred, http.MethodPut, "/olympos/"+key, body), http.StatusOK)
	wantRefused(t, e.losePut(t, a.cred, "/olympos/"+key, body, 5000), http.StatusBadRequest, "IncompleteBody")
	wantStatus(t, e.do(t, a.cred, http.MethodPut, "/olympos/"+key, body), http.StatusOK)
	wantOneObject(t, a, key, body)
}

// TestHandlerLostPart: the part in order streams into the object as it
// arrives, so what a lost one brought is in the object already. The part
// sent again must begin with those bytes, and only the rest is written.
func TestHandlerLostPart(t *testing.T) {
	e := newEnv(t)
	parts := []string{pattern(200 << 10), "2" + pattern(200<<10), "the last part"}
	whole := strings.Join(parts, "")
	for name, tries := range map[string][]int{
		"before the first byte":      {0},
		"in the middle":              {100_001},
		"before the last byte":       {len(parts[1]) - 1},
		"again, further on":          {50_000, 150_000},
		"again, not as far":          {150_000, 50_000},
		"again, at the same byte":    {70_000, 70_000},
		"again, before the first":    {70_000, 0},
		"three times, back and on":   {90_000, 10, 120_000},
		"again, before the last one": {1, len(parts[1]) - 1},
	} {
		t.Run(name, func(t *testing.T) {
			a := e.backup(t)
			m := e.createUpload(t, a, a.prefix+"data/big.bin")
			tags := make([]string, 3)
			tags[0] = etagOf(t, m.part(t, 1, parts[0]))
			tags[2] = etagOf(t, m.part(t, 3, parts[2])) // waits on disk
			for _, sent := range tries {
				m.losePart(t, 2, parts[1], sent)
				notStopped(t, a.s)
			}
			tags[1] = etagOf(t, m.part(t, 2, parts[1]))
			wantStatus(t, m.complete(t, tags...), http.StatusOK)
			wantOneObject(t, a, m.key, whole)
			if n := len(a.sink.all()); n != 1 {
				t.Errorf("%d puts at the sink, want the one of the upload", n)
			}
			if n := spillFiles(t, e.spillDir); n != 0 {
				t.Errorf("%d spill files left", n)
			}
		})
	}
	t.Run("the first part", func(t *testing.T) {
		a := e.backup(t)
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		m.losePart(t, 1, parts[0], 40_000)
		tag := etagOf(t, m.part(t, 1, parts[0]))
		wantStatus(t, m.complete(t, tag), http.StatusOK)
		wantOneObject(t, a, m.key, parts[0])
	})
	t.Run("every part", func(t *testing.T) {
		// What one part left must not be taken for the next one's.
		a := e.backup(t)
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		var tags []string
		for i, p := range parts {
			m.losePart(t, i+1, p, len(p)/2)
			tags = append(tags, etagOf(t, m.part(t, i+1, p)))
		}
		wantStatus(t, m.complete(t, tags...), http.StatusOK)
		wantOneObject(t, a, m.key, whole)
	})
	t.Run("of a stored key", func(t *testing.T) {
		a := e.backup(t)
		key := a.prefix + "data/big.bin"
		for range 2 {
			m := e.createUpload(t, a, key)
			m.losePart(t, 1, parts[0], 40_000)
			tag := etagOf(t, m.part(t, 1, parts[0]))
			wantStatus(t, m.complete(t, tag), http.StatusOK)
		}
		wantOneObject(t, a, key, parts[0])
	})
}

// TestHandlerLostPartOtherBody: the bytes of a lost part stay in the object,
// so a part sent again that does not begin with them must stop the run: the
// object would not be what the client signed.
func TestHandlerLostPartOtherBody(t *testing.T) {
	e := newEnv(t)
	body := pattern(200 << 10)
	for name, again := range map[string]string{
		"another first byte":           "x" + body[1:],
		"another byte before the loss": body[:99_999] + "x" + body[100_000:],
		"shorter than what was lost":   body[:99_999],
		"empty":                        "",
	} {
		t.Run(name, func(t *testing.T) {
			a := e.backup(t)
			m := e.createUpload(t, a, a.prefix+"data/big.bin")
			m.losePart(t, 1, body, 100_000)
			wantRefused(t, m.part(t, 1, again), http.StatusForbidden, "InvalidPart")
			if got := stopReason(t, a.s); got != ingest.ReasonMultipart {
				t.Errorf("stop reason %q", got)
			}
			if puts := a.sink.waitPuts(t, 1); puts[0].err == nil {
				t.Error("the object was stored")
			}
			if n := len(a.s.Objects()); n != 0 {
				t.Errorf("%d objects", n)
			}
		})
	}
	t.Run("a body that is not the signed one", func(t *testing.T) {
		a := e.backup(t)
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		m.losePart(t, 1, body, 100_000)
		r := e.do(t, a.cred, http.MethodPut, m.target(1), body[:150_000]+"x"+body[150_001:],
			withHeader("X-Amz-Content-Sha256", hexSHA256(body)))
		wantRefused(t, r, http.StatusBadRequest, "XAmzContentSHA256Mismatch")
		if got := stopReason(t, a.s); got != ingest.ReasonBadDigest {
			t.Errorf("stop reason %q", got)
		}
	})
}

// TestHandlerCompleteAfterLostPart: a part list without the part that was
// lost cannot complete the upload: the object already holds bytes of that
// part, which no digest covers.
func TestHandlerCompleteAfterLostPart(t *testing.T) {
	e := newEnv(t)
	a := e.backup(t)
	m := e.createUpload(t, a, a.prefix+"data/big.bin")
	body := pattern(200 << 10)
	tag := etagOf(t, m.part(t, 1, body))
	m.losePart(t, 2, body, 100_000)
	wantRefused(t, m.complete(t, tag), http.StatusForbidden, "InvalidPart")
	if got := stopReason(t, a.s); got != ingest.ReasonMultipart {
		t.Errorf("stop reason %q", got)
	}
	if puts := a.sink.waitPuts(t, 1); puts[0].err == nil {
		t.Error("the object was stored")
	}
	if n := len(a.s.Objects()); n != 0 {
		t.Errorf("%d objects", n)
	}
}

// TestHandlerLostSpilledPart: a part that came before its turn and lost its
// body leaves nothing on disk nor in the budget, and is taken when it is
// sent again.
func TestHandlerLostSpilledPart(t *testing.T) {
	parts := []string{"first", pattern(100 << 10)}
	e := newEnv(t, ingest.WithSpillLimit(int64(len(parts[1]))))
	a := e.backup(t)
	m := e.createUpload(t, a, a.prefix+"data/big.bin")
	for range 2 {
		m.losePart(t, 2, parts[1], 60_000)
		notStopped(t, a.s)
		if n := spillFiles(t, e.spillDir); n != 0 {
			t.Errorf("%d spill files left", n)
		}
		if n := ingest.Spilled(a.s); n != 0 {
			t.Errorf("%d bytes counted as spilled", n)
		}
	}
	tags := make([]string, 2)
	tags[1] = etagOf(t, m.part(t, 2, parts[1]))
	tags[0] = etagOf(t, m.part(t, 1, parts[0]))
	wantStatus(t, m.complete(t, tags...), http.StatusOK)
	wantOneObject(t, a, m.key, strings.Join(parts, ""))
}

// TestHandlerPartSentAgainInFlight: a client that gave up a part sends it
// again before the endpoint saw the first connection end. The second one
// waits for the first, whose end decides what it brought.
func TestHandlerPartSentAgainInFlight(t *testing.T) {
	e := newEnv(t)
	parts := []string{pattern(200 << 10), "2" + pattern(200<<10)}
	for name, n := range map[string]int{"in order": 1, "waiting on disk": 2} {
		t.Run(name, func(t *testing.T) {
			a := e.backup(t)
			m := e.createUpload(t, a, a.prefix+"data/big.bin")
			body := parts[n-1]
			before := a.s.Transferred()
			first := e.sendHalf(t, a.cred, m.target(n), body, 100_000)
			deadline := time.Now().Add(5 * time.Second)
			for a.s.Transferred() < before+100_000 {
				if time.Now().After(deadline) {
					t.Fatal("the first try never arrived")
				}
				time.Sleep(5 * time.Millisecond)
			}
			type answer struct {
				r   reply
				err error
			}
			again := make(chan answer, 1)
			go func() {
				r, err := e.tryDo(a.cred, http.MethodPut, m.target(n), body)
				again <- answer{r, err}
			}()
			select {
			case r := <-again:
				t.Fatalf("answered while the first try was open: %s %v", r.r, r.err)
			case <-time.After(200 * time.Millisecond):
			}
			first.lose(t)
			tags := make([]string, 2)
			select {
			case r := <-again:
				if r.err != nil {
					t.Fatal(r.err)
				}
				tags[n-1] = etagOf(t, r.r)
			case <-time.After(10 * time.Second):
				t.Fatal("the part sent again was never answered")
			}
			tags[2-n] = etagOf(t, m.part(t, 3-n, parts[2-n]))
			wantStatus(t, m.complete(t, tags...), http.StatusOK)
			wantOneObject(t, a, m.key, parts[0]+parts[1])
		})
	}
	t.Run("the upload is replaced", func(t *testing.T) {
		a := e.backup(t)
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		before := a.s.Transferred()
		e.sendHalf(t, a.cred, m.target(1), parts[0], 100_000)
		deadline := time.Now().Add(5 * time.Second)
		for a.s.Transferred() < before+100_000 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		done := make(chan reply, 1)
		go func() {
			r, _ := e.tryDo(a.cred, http.MethodPut, m.target(1), parts[0])
			done <- r
		}()
		time.Sleep(100 * time.Millisecond)
		m2 := e.createUpload(t, a, m.key)
		select {
		case r := <-done:
			wantRefused(t, r, http.StatusForbidden, "NoSuchUpload")
		case <-time.After(5 * time.Second):
			t.Fatal("the part of the replaced upload still waits")
		}
		wantStatus(t, m2.complete(t, etagOf(t, m2.part(t, 1, parts[0]))), http.StatusOK)
		wantOneObject(t, a, m.key, parts[0])
	})
	t.Run("the session ends", func(t *testing.T) {
		a := e.backup(t)
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		e.sendHalf(t, a.cred, m.target(1), parts[0], 100_000)
		a.sink.waitStarted(t, 1)
		done := make(chan reply, 1)
		go func() {
			r, _ := e.tryDo(a.cred, http.MethodPut, m.target(1), parts[0])
			done <- r
		}()
		time.Sleep(100 * time.Millisecond)
		a.s.Revoke("run ended")
		select {
		case r := <-done:
			if r.status == http.StatusOK {
				t.Error("the part succeeded")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the part sent again still waits")
		}
	})
}

// TestHandlerLostBodyLimit: a connection that never lasts for a body must
// not keep a run going for ever: one body may be lost only so often.
func TestHandlerLostBodyLimit(t *testing.T) {
	e := newEnv(t)
	body := pattern(20_000)
	check := func(t *testing.T, a *run, lose func() reply) {
		t.Helper()
		for i := range ingest.MaxLostBodies {
			wantRefused(t, lose(), http.StatusBadRequest, "IncompleteBody")
			if r := a.s.StopReason(); r != "" {
				t.Fatalf("stopped after %d lost bodies: %s", i+1, r)
			}
		}
		wantRefused(t, lose(), http.StatusBadRequest, "IncompleteBody")
		if got := stopReason(t, a.s); got != ingest.ReasonIncompleteBody {
			t.Errorf("stop reason %q", got)
		}
	}
	t.Run("PutObject", func(t *testing.T) {
		a := e.backup(t)
		check(t, a, func() reply { return e.losePut(t, a.cred, "/olympos/"+a.prefix+"data/x.bin", body, 10_000) })
	})
	t.Run("PutObject of a stored key", func(t *testing.T) {
		a := e.backup(t)
		wantStatus(t, e.do(t, a.cred, http.MethodPut, "/olympos/"+a.prefix+"data/x.bin", body), http.StatusOK)
		check(t, a, func() reply { return e.losePut(t, a.cred, "/olympos/"+a.prefix+"data/x.bin", body, 10_000) })
	})
	for name, n := range map[string]int{"the part in order": 1, "a part before its turn": 2} {
		t.Run(name, func(t *testing.T) {
			a := e.backup(t)
			m := e.createUpload(t, a, a.prefix+"data/big.bin")
			check(t, a, func() reply { return e.losePut(t, a.cred, m.target(n), body, 10_000) })
			if puts := a.sink.waitPuts(t, 1); puts[0].err == nil {
				t.Error("the object was stored")
			}
		})
	}
	t.Run("a part received already", func(t *testing.T) {
		a := e.backup(t)
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		etagOf(t, m.part(t, 1, body))
		check(t, a, func() reply { return e.losePut(t, a.cred, m.target(1), body, 10_000) })
	})
	t.Run("each body has its own count", func(t *testing.T) {
		a := e.backup(t)
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		var tags []string
		for n := 1; n <= 3; n++ {
			for range ingest.MaxLostBodies {
				m.losePart(t, n, body, 10_000)
			}
			tags = append(tags, etagOf(t, m.part(t, n, body)))
		}
		wantStatus(t, m.complete(t, tags...), http.StatusOK)
		wantOneObject(t, a, m.key, strings.Repeat(body, 3))
	})
}

// TestHandlerLostBodyNotCharged: the bytes of a body that was lost and sent
// again count once against the run's quota, as they are stored once.
func TestHandlerLostBodyNotCharged(t *testing.T) {
	e := newEnv(t)
	body := pattern(100 << 10)
	size := int64(len(body))
	quota := func(n int64) func(*ingest.OpenOptions) { return func(o *ingest.OpenOptions) { o.MaxBytes = n } }

	t.Run("PutObject", func(t *testing.T) {
		a := e.backup(t, quota(size))
		key := a.prefix + "data/x.bin"
		for range 2 {
			e.losePut(t, a.cred, "/olympos/"+key, body, 50_000)
		}
		wantStatus(t, e.do(t, a.cred, http.MethodPut, "/olympos/"+key, body), http.StatusOK)
		wantOneObject(t, a, key, body)
	})
	t.Run("parts", func(t *testing.T) {
		a := e.backup(t, quota(2*size))
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		tags := make([]string, 2)
		for _, sent := range []int{90_000, 10_000, 95_000} {
			m.losePart(t, 2, body, sent) // waits on disk
		}
		tags[1] = etagOf(t, m.part(t, 2, body))
		for _, sent := range []int{90_000, 10_000, 95_000} {
			m.losePart(t, 1, body, sent)
		}
		tags[0] = etagOf(t, m.part(t, 1, body))
		wantStatus(t, m.complete(t, tags...), http.StatusOK)
		wantOneObject(t, a, m.key, body+body)
	})
	t.Run("lost bodies without end", func(t *testing.T) {
		// A destination may keep what a dropped object staged for days
		// (Azure's uncommitted blocks), so the run's limit bounds the lost
		// bytes too: what is lost beyond it counts as written.
		a := e.backup(t, quota(3*size))
		var i int
		for i = 0; i < 20 && a.s.StopReason() == ""; i++ {
			e.losePut(t, a.cred, fmt.Sprintf("/olympos/%sdata/%d.bin", a.prefix, i), body, 90_000)
		}
		if got := a.s.StopReason(); got != ingest.ReasonQuota || i != 7 {
			t.Errorf("stop reason %q after %d lost bodies, want the quota after 7", got, i)
		}
	})
	t.Run("what is stored counts in full", func(t *testing.T) {
		a := e.backup(t, quota(2*size-1))
		m := e.createUpload(t, a, a.prefix+"data/big.bin")
		for _, sent := range []int{90_000, 10_000, 95_000} {
			m.losePart(t, 1, body, sent)
		}
		etagOf(t, m.part(t, 1, body))
		wantStatus(t, m.part(t, 2, body), http.StatusForbidden)
		if got := stopReason(t, a.s); got != ingest.ReasonQuota {
			t.Errorf("stop reason %q", got)
		}
	})
}

// TestHandlerLogsLostBody: the log of a body that broke off says how far it
// got, the longest time the endpoint left it unread, and the read's own
// error, which tells a slow destination from a cut connection.
func TestHandlerLogsLostBody(t *testing.T) {
	e := newEnv(t)
	a := e.backup(t)
	a.sink.stall, a.sink.stalled, a.sink.stallAfter = make(chan struct{}), make(chan struct{}), 1
	body := pattern(200 << 10)
	h := e.sendHalf(t, a.cred, "/olympos/"+a.prefix+"data/x.bin", body, 150_000)
	<-a.sink.stalled
	time.Sleep(300 * time.Millisecond)
	close(a.sink.stall)
	h.lose(t)
	wantStatus(t, e.do(t, a.cred, http.MethodPut, "/olympos/"+a.prefix+"data/x.bin", body), http.StatusOK)

	var lost, whole map[string]any
	for _, l := range e.requestLogs(t) {
		if l["op"] != "PutObject" {
			continue
		}
		if l["status"] == "200" {
			whole = l
		} else {
			lost = l
		}
	}
	if lost["level"] != "WARN" || lost["got_bytes"] != float64(150_000) || lost["body_bytes"] != float64(len(body)) ||
		lost["broke_off"] != io.ErrUnexpectedEOF.Error() {
		t.Errorf("the log of a lost body: %v", lost)
	}
	if ms, _ := lost["unread_ms"].(float64); ms < 200 || ms > 10_000 {
		t.Errorf("unread_ms %v, want about 300", lost["unread_ms"])
	}
	if _, ok := whole["broke_off"]; ok || whole == nil {
		t.Errorf("the log of a whole body: %v", whole)
	}
}

// requestLogs are the endpoint's "ingest request" lines.
func (e *env) requestLogs(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		if m["msg"] == "ingest request" {
			out = append(out, m)
		}
	}
	return out
}
