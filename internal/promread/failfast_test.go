package promread

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// One Explore user's timeouts stop that person's Explore queries on the
// cluster, never the cluster for everyone: a free query that times out
// says only that it is heavy (security review v0.11, finding 4).
func TestOneExploreUserDoesNotStopTheCluster(t *testing.T) {
	c := uuid.New()
	prom := newFakeProm(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if strings.HasPrefix(r.Form.Get("query"), "heavy") {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"error","errorType":"timeout","error":"query timed out in expression evaluation"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	})
	rd, _ := newTestReader(t, map[uuid.UUID]*fakeProm{c: prom})
	explore := func(who, expr string) error {
		_, err := rd.Do(context.Background(), Query{Cluster: c, Principal: who, Explore: true, Endpoint: EPQuery, Expr: expr})
		return err
	}
	for i := 0; i < Timeouts; i++ {
		if err := explore("user:mallory", fmt.Sprintf("heavy%d", i)); !errors.Is(err, ErrTimeout) {
			t.Fatalf("timeout %d: %v", i, err)
		}
	}
	if _, err := rd.Do(context.Background(), instant(c, `sum(up)`, "display:wall")); err != nil {
		t.Fatalf("a display's panel after one person's timeouts: %v", err)
	}
	if err := explore("user:alice", "up"); err != nil {
		t.Fatalf("another person's Explore: %v", err)
	}
	// That person's own Explore waits, and says why: Prometheus answers
	// everyone else (v0.11.0-rc.1 lab test).
	u, ok := AsUnavailable(explore("user:mallory", "count(up)"))
	if !ok || u.Reason != ReasonExploreStopped || u.RetryAfter <= 0 {
		t.Fatalf("the person whose queries timed out: %v", u)
	}
	if got := UnavailableText(u.Reason); got != "Your last Explore queries on this cluster timed out; Explore waits before it asks this Prometheus again." {
		t.Fatalf("text: %q", got)
	}
}
