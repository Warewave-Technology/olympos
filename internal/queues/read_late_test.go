//go:build dev

package queues_test

import (
	"context"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// TestLateCollection: a cluster whose collection has not started for two
// intervals and one collection's timeout says so, on the overview and on
// its page, until a collection starts again. Before, nothing said that its
// snapshot, samples, diagnoses and alerts had stopped.
func TestLateCollection(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	rowOf := func() queues.ClusterRow {
		t.Helper()
		var list struct{ Items []queues.ClusterRow }
		if code := viewer.Do("GET", "/api/v1/queues/clusters", nil, &list); code != 200 || len(list.Items) != 1 {
			t.Fatalf("list: %d %+v", code, list)
		}
		var one queues.ClusterDetail
		if code := viewer.Do("GET", r.path(""), nil, &one); code != 200 {
			t.Fatalf("cluster: %d", code)
		}
		if one.CollectionError != list.Items[0].CollectionError || one.Health != list.Items[0].Health {
			t.Fatalf("the overview and the page disagree: %+v, %+v", list.Items[0], one.ClusterRow)
		}
		return list.Items[0]
	}
	start := r.now
	r.now = start.Add(queues.LateAfter(queues.DefaultInterval))
	if row := rowOf(); row.CollectionError != "" || row.Health != "healthy" {
		t.Fatalf("on time: %s %s %q", row.Health, row.CollectionError, row.CollectionDetail)
	}
	r.now = start.Add(queues.LateAfter(queues.DefaultInterval) + time.Minute)
	row := rowOf()
	if row.CollectionError != queues.CollectionLate || row.Health != "unknown" ||
		row.CollectionDetail != "No collection has started for 3 minutes; they run every 30 s. The collector is behind, or not running." ||
		row.CollectedAt == nil || row.Streams != 5 {
		t.Fatalf("late: %+v", row)
	}
	if err := r.col.CollectNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if row := rowOf(); row.CollectionError != "" || row.Health != "healthy" {
		t.Fatalf("collected again: %s %s %q", row.Health, row.CollectionError, row.CollectionDetail)
	}
}
