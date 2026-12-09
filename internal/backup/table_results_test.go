package backup_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

// TestRestoreItemJSONCompatible: tables stays a number and table_results is
// left out when there are none, so restore requests' JSON and the web types
// keep their shape.
func TestRestoreItemJSONCompatible(t *testing.T) {
	b, err := json.Marshal(backup.RestoreItem{Name: "shop", Status: "succeeded", Tables: 3, Rows: 7})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if n, ok := m["tables"].(float64); !ok || n != 3 {
		t.Fatalf("tables: %s", b)
	}
	for _, k := range []string{"table_results", "table_results_truncated"} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s is in an item without table results: %s", k, b)
		}
	}

	rows := int64(5)
	it := backup.RestoreItem{Name: "shop", Tables: 1, TableResults: []backup.TableResult{
		{Name: "public.a", Kind: backup.TableKindTable, RowsRestored: &rows, Status: backup.TableRead}}}
	b, _ = json.Marshal(it)
	want := `"table_results":[{"name":"public.a","kind":"table","rows_restored":5,"status":"read"}]`
	if !strings.Contains(string(b), want) || !strings.Contains(string(b), `"tables":1`) {
		t.Fatalf("got %s, want %s", b, want)
	}
	var back backup.RestoreItem
	if err := json.Unmarshal(b, &back); err != nil || len(back.TableResults) != 1 || *back.TableResults[0].RowsRestored != 5 {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}

// TestCapTableResults: at most MaxTableResults per item, failures first, the
// rest counted in Truncated.
func TestCapTableResults(t *testing.T) {
	it := backup.RestoreItem{Name: "shop"}
	for i := 0; i < 600; i++ {
		st := backup.TableMatch
		switch i {
		case 550:
			st = backup.TableMismatch
		case 599:
			st = backup.TableUnreadable
		case 580:
			st = backup.TableLeftOut
		}
		it.TableResults = append(it.TableResults, backup.TableResult{Name: fmt.Sprint("t", i), Kind: backup.TableKindTable, Status: st})
	}
	it.CapTableResults()
	if len(it.TableResults) != backup.MaxTableResults || it.TableResultsTruncated != 100 {
		t.Fatalf("kept %d, truncated %d", len(it.TableResults), it.TableResultsTruncated)
	}
	got := []string{it.TableResults[0].Name, it.TableResults[1].Name, it.TableResults[2].Name, it.TableResults[3].Name}
	if strings.Join(got, ",") != "t550,t599,t580,t0" {
		t.Fatalf("order: %v", got)
	}
	// Under the cap nothing changes.
	small := backup.RestoreItem{TableResults: it.TableResults[:3]}
	small.CapTableResults()
	if len(small.TableResults) != 3 || small.TableResultsTruncated != 0 {
		t.Fatalf("small: %+v", small)
	}
}
