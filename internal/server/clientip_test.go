package server

import (
	"net/http"
	"testing"
)

// Review v0.5 #6: the client is the entry the outermost trusted proxy added
// to X-Forwarded-For, counted from the right; what the client sent itself
// is left of it and never used.
func TestClientAddr(t *testing.T) {
	for _, c := range []struct {
		peer string
		xff  []string
		hops int
		want string
	}{
		{"10.1.2.3:5555", nil, 1, "10.1.2.3"},
		{"10.1.2.3:5555", []string{"198.51.100.7"}, 0, "10.1.2.3"},
		{"10.1.2.3:5555", []string{"198.51.100.7"}, 1, "198.51.100.7"},
		{"10.1.2.3:5555", []string{"192.0.2.9, 198.51.100.7"}, 1, "198.51.100.7"},
		{"10.1.2.3:5555", []string{"192.0.2.9", "198.51.100.7"}, 1, "198.51.100.7"},
		{"10.1.2.3:5555", []string{"192.0.2.9, 203.0.113.5, 198.51.100.7"}, 2, "203.0.113.5"},
		// Fewer entries than hops: the request skipped an outer proxy, and
		// every entry it has was added by one of ours.
		{"10.1.2.3:5555", []string{"198.51.100.7"}, 2, "198.51.100.7"},
		// Ports (Azure Application Gateway adds them) and IPv6.
		{"10.1.2.3:5555", []string{"198.51.100.7:61234"}, 1, "198.51.100.7"},
		{"10.1.2.3:5555", []string{"[2001:db8::1]:443"}, 1, "2001:db8::1"},
		{"[2001:db8::2]:5555", nil, 1, "2001:db8::2"},
		{"10.1.2.3:5555", []string{" 2001:DB8::1 "}, 1, "2001:db8::1"},
		{"10.1.2.3:5555", []string{"[2001:db8::1]"}, 1, "2001:db8::1"},
		{"10.1.2.3:5555", []string{"::ffff:198.51.100.7"}, 1, "198.51.100.7"},
		// An entry that is not an address: the peer.
		{"10.1.2.3:5555", []string{"unknown"}, 1, "10.1.2.3"},
		{"10.1.2.3:5555", []string{""}, 1, "10.1.2.3"},
		{"pipe", nil, 1, "pipe"},
	} {
		r := &http.Request{RemoteAddr: c.peer, Header: http.Header{}}
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := clientAddr(r, c.hops); got != c.want {
			t.Errorf("%s %q hops %d: %q, want %q", c.peer, c.xff, c.hops, got, c.want)
		}
	}
}
