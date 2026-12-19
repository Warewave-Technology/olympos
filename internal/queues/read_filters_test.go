//go:build dev

package queues_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestConsumerFilterSubjectsTotal: a stream's page gives each consumer's
// number of filter subjects beside the ones kept, so that a list the
// collector cut to 16 says so, as subjects_total does for a stream's
// subjects (#284). The consumers page leaves both out.
func TestConsumerFilterSubjectsTotal(t *testing.T) {
	r := newReadEnv(t)
	viewer := r.e.Login(r.e.Principal("viewer", "Member", "viewer@env=prod"))
	subjects := func(n int) string {
		var s []string
		for i := range n {
			s = append(s, fmt.Sprintf("%q", string(rune('a'+i))))
		}
		return "[" + strings.Join(s, ",") + "]"
	}
	reader := func(name, details string) string {
		return `{"account":"APP","destination":"S0001","name":"` + name + `","leader":"n1","from_leader":true,"details":{"type":"pull","durable":true,` + details + `}}`
	}
	// As the collector stores them: the total only when the list was cut.
	readers := "[" + strings.Join([]string{
		reader("cut", `"filter_subjects":`+subjects(16)+`,"filter_subjects_total":17`),
		reader("three", `"filter_subjects":`+subjects(3)),
		reader("none", `"replicas":1`),
	}, ",") + "]"
	setRow(t, r, r.qc, []byte(readers), []byte("[]"), 0)

	var page struct {
		ConsumerList []struct {
			Name                string   `json:"name"`
			FilterSubjects      []string `json:"filter_subjects"`
			FilterSubjectsTotal *int     `json:"filter_subjects_total"`
		} `json:"consumer_list"`
	}
	if code := viewer.Do("GET", r.path("/stream?account=APP&name=S0001"), nil, &page); code != 200 {
		t.Fatalf("stream: %d", code)
	}
	want := map[string][2]int{"cut": {16, 17}, "three": {3, 3}, "none": {0, 0}}
	if len(page.ConsumerList) != len(want) {
		t.Fatalf("%d consumers", len(page.ConsumerList))
	}
	for _, c := range page.ConsumerList {
		w := want[c.Name]
		if len(c.FilterSubjects) != w[0] || c.FilterSubjectsTotal == nil || *c.FilterSubjectsTotal != w[1] {
			t.Errorf("%s: %d filter subjects of %v, want %d of %d", c.Name, len(c.FilterSubjects), c.FilterSubjectsTotal, w[0], w[1])
		}
	}
	var list struct{ Items []json.RawMessage }
	if code := viewer.Do("GET", r.path("/consumers?stream=S0001"), nil, &list); code != 200 || len(list.Items) != 3 {
		t.Fatalf("consumers: %d, %d", code, len(list.Items))
	}
	for _, it := range list.Items {
		if strings.Contains(string(it), "filter_subjects") {
			t.Errorf("the consumers page lists filter subjects: %s", it)
		}
	}
}
