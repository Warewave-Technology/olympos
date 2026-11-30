package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// clientAddr is the address a request comes from (review v0.5 #6). Each of
// the hops proxies in front appends the address it received the request
// from to X-Forwarded-For, so the client is the entry the outermost one
// added: hops from the right. Entries left of it are whatever the client
// sent and are never used. With fewer entries than hops the request skipped
// an outer proxy, and its leftmost entry is still one of ours. With hops 0,
// no entry, or one that is not an address, it is the TCP peer.
func clientAddr(r *http.Request, hops int) string {
	if hops > 0 {
		var xff []string
		for _, v := range r.Header.Values("X-Forwarded-For") {
			xff = append(xff, strings.Split(v, ",")...)
		}
		if len(xff) > 0 {
			if a, ok := parseAddr(xff[max(0, len(xff)-hops)]); ok {
				return a
			}
		}
	}
	if a, ok := parseAddr(r.RemoteAddr); ok {
		return a
	}
	return r.RemoteAddr
}

// parseAddr reads an IP address, with or without a port.
func parseAddr(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}
