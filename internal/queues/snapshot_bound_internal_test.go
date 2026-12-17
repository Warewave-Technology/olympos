package queues

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Marshal writes <, > and & as themselves, and JSONSize is its length.
func TestMarshalWithoutHTMLEscaping(t *testing.T) {
	v := Destination{Name: "<a>&b", Details: json.RawMessage(`{"s":["<>"]}`)}
	b, err := Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `\u00`) || !strings.Contains(string(b), `"name":"<a>&b"`) || !strings.Contains(string(b), `["<>"]`) {
		t.Fatalf("%s", b)
	}
	if JSONSize(v) != int64(len(b)) {
		t.Fatalf("JSONSize %d, Marshal %d", JSONSize(v), len(b))
	}
	// A character costs at most two bytes once the control characters are
	// gone (the providers remove them).
	if n := JSONSize(strings.Repeat(`<>&"\`, 100)); n > 2*500+2 {
		t.Fatalf("%d bytes", n)
	}
}

func bigSnapshot(streams, readers, clients int, name string) *Snapshot {
	s := &Snapshot{Cluster: Cluster{Name: "c"}, Nodes: []Node{{Pod: "n1", Up: true}}}
	for i := range streams {
		s.Destinations = append(s.Destinations, Destination{Account: "A", Name: fmt.Sprintf("s%d-%s", i, name),
			Details: json.RawMessage(`{"subjects":["` + name + `"]}`)})
	}
	for i := range readers {
		s.Readers = append(s.Readers, Reader{Account: "A", Destination: "s0", Name: fmt.Sprintf("r%d-%s", i, name),
			Clients: []ClientRef{{Node: "n1", CID: 1, Name: name}}})
	}
	for i := range clients {
		s.Clients = append(s.Clients, Client{Node: "n1", CID: uint64(i), Name: name})
	}
	return s
}

// MarshalSnapshot writes what json.Marshal of storedSnapshot and of the
// clients would, without the escapes.
func TestMarshalSnapshotRoundTrip(t *testing.T) {
	s := bigSnapshot(3, 2, 2, "<x>")
	s.SlowClients = []ClosedClient{{Node: "n1", CID: 9, Reason: "Slow Consumer (Pending Bytes)"}}
	data, clients, err := MarshalSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	var got storedSnapshot
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	var gotClients []Client
	if err := json.Unmarshal(clients, &gotClients); err != nil {
		t.Fatal(err)
	}
	want := storedSnapshot{Cluster: s.Cluster, Nodes: s.Nodes, Destinations: s.Destinations, Readers: s.Readers, SlowClients: s.SlowClients}
	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(got)
	if string(wb) != string(gb) || !reflect.DeepEqual(gotClients, s.Clients) {
		t.Fatalf("data %s\nwant %s", gb, wb)
	}
	if strings.Contains(string(data), `\u003c`) {
		t.Fatal("escaped")
	}
	if strings.ContainsRune(string(data), '\n') || strings.ContainsRune(string(clients), '\n') {
		t.Fatal("newlines between the elements")
	}
	// No clients: an empty list, as before.
	_, clients, _ = MarshalSnapshot(&Snapshot{})
	if string(clients) != "[]" {
		t.Fatalf("%s", clients)
	}
}

// Apply holds any snapshot within MaxSnapshotBytes as JSON, whatever its
// provider did, keeping the servers and the first of each list, and says
// what it left out.
func TestApplyFitsTheSnapshot(t *testing.T) {
	name := strings.Repeat("<", 4096)
	s := bigSnapshot(5000, 5000, 5000, name)
	Limits{}.Apply(s)
	data, clients, err := MarshalSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d streams, %d consumers, %d connections: %d MiB; %q", len(s.Destinations), len(s.Readers), len(s.Clients),
		(len(data)+len(clients))>>20, s.Truncated)
	if len(data)+len(clients) > MaxSnapshotBytes || len(s.Nodes) != 1 || len(s.Destinations) == 0 || len(s.Destinations) == 5000 {
		t.Fatalf("%d bytes, %d streams", len(data)+len(clients), len(s.Destinations))
	}
	want := fmt.Sprintf("snapshot: more than 32 MiB as JSON; kept %s of 5,000 streams, %d of 5,000 consumers, %d of 5,000 connections",
		thousands(int64(len(s.Destinations))), len(s.Readers), len(s.Clients))
	if len(s.Truncated) != 1 || s.Truncated[0] != want {
		t.Fatalf("%q, want %q", s.Truncated, want)
	}
	// A snapshot within the bound is left alone.
	small := bigSnapshot(10, 10, 10, "x")
	Limits{}.Apply(small)
	if len(small.Destinations) != 10 || len(small.Readers) != 10 || len(small.Clients) != 10 || len(small.Truncated) != 0 {
		t.Fatalf("%+v", small.Truncated)
	}
}

// Held counts against MaxServerHeldBytes and gives everything back.
func TestHeld(t *testing.T) {
	// a borrows all the pool, b holds its share, and c can still take its
	// own; the server never holds more than MaxServerHeldBytes.
	var a, b, c Held
	if !a.Take(ShareHeldBytes+PoolHeldBytes) || a.Take(1) || !a.Full() {
		t.Fatalf("a holds %d", a.Bytes())
	}
	if !b.Take(ShareHeldBytes) || b.Take(1) || !b.Full() || !c.Take(ShareHeldBytes/2) || c.Full() {
		t.Fatalf("held %d", ServerHeld())
	}
	// a gives back 1 MiB of what it borrowed: b may take it.
	a.Give(1 << 20)
	if !b.Take(1<<20) || a.Take(1) {
		t.Fatalf("held %d", ServerHeld())
	}
	b.Give(b.Bytes() + 1) // at most what it holds
	if b.Bytes() != 0 || ServerHeld() != a.Bytes()+c.Bytes() {
		t.Fatalf("held %d", ServerHeld())
	}
	// Past MaxCollections at once, the total still holds.
	more := make([]Held, MaxCollections)
	for i := range more {
		more[i].Take(ShareHeldBytes)
	}
	if ServerHeld() > MaxServerHeldBytes {
		t.Fatalf("held %d", ServerHeld())
	}
	for i := range more {
		more[i].Release()
	}
	a.Release()
	c.Release()
	var none *Held
	none.Release()
	if !none.Take(1<<40) || none.Bytes() != 0 || none.Full() || ServerHeld() != 0 {
		t.Fatalf("held %d", ServerHeld())
	}
}
