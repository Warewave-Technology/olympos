// Package email sends email over SMTP for everything in Olympos that sends
// email (scheduled reports today), with the settings of Settings › Email or
// of the config file's email block (docs/design/scheduled-reports.md,
// decision 15; docs/design/local-auth.md §6).
//
// Plain SMTP is never used: the connection is STARTTLS (a server that does
// not offer it is refused) or implicit TLS, and the certificate is always
// verified, against the system CAs plus an optional private CA. Recipients
// are bare addresses in the allowed recipient domains, matched exactly.
// Header values with CR or LF are refused before anything is sent.
package email

import (
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
)

// MaxDomains is the most allowed recipient domains.
const MaxDomains = 100

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// HasLineBreak reports whether s holds CR or LF: such a value is refused
// in a header (header injection).
func HasLineBreak(s string) bool { return strings.ContainsAny(s, "\r\n") }

// ParseAddress checks a recipient or sender address: one bare address (no
// display name, no group), ASCII only (an international domain in its
// xn-- form), as net/mail parses it. It returns the address lowercased.
func ParseAddress(s string) (string, error) {
	if HasLineBreak(s) {
		return "", errors.New("no line breaks")
	}
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", errors.New("an email address is required")
	case len(s) > 254:
		return "", errors.New("at most 254 characters")
	}
	for _, r := range s {
		if r > 126 || r < 33 {
			return "", errors.New("ASCII only, no spaces: write an international domain in its xn-- form")
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return "", errors.New("an address such as name@example.com")
	}
	at := strings.LastIndexByte(a.Address, '@')
	if at < 1 || !domainRe.MatchString(strings.ToLower(a.Address[at+1:])) {
		return "", errors.New("an address such as name@example.com")
	}
	return strings.ToLower(a.Address), nil
}

// Domain is an address's domain.
func Domain(addr string) string {
	if at := strings.LastIndexByte(addr, '@'); at >= 0 {
		return strings.ToLower(addr[at+1:])
	}
	return ""
}

// DomainAllowed reports whether addr's domain is one of domains, exactly:
// a subdomain is not allowed by its parent.
func DomainAllowed(addr string, domains []string) bool {
	d := Domain(addr)
	for _, x := range domains {
		if d != "" && d == x {
			return true
		}
	}
	return false
}

// CheckRecipient parses addr and checks it against the allowed domains.
// The old relaying forms are refused, so that only the domain after the
// last @ can receive: a % or ! in the local part (user%other@domain,
// a!b!user@domain) and a source route (@relay:user@domain).
func CheckRecipient(addr string, domains []string) (string, error) {
	a, err := ParseAddress(addr)
	if err != nil {
		return "", err
	}
	if local := a[:strings.LastIndexByte(a, '@')]; strings.ContainsAny(local, "%!@:") {
		return "", errors.New("no %, ! or source route in an address: they ask a mail server to relay it elsewhere")
	}
	if !DomainAllowed(a, domains) {
		if len(domains) == 0 {
			return "", errors.New("no recipient domain is allowed yet (Settings › Email)")
		}
		return "", fmt.Errorf("%s is not an allowed recipient domain (Settings › Email)", Domain(a))
	}
	return a, nil
}

// NormalizeDomains lowercases, checks and de-duplicates the allowed
// recipient domains, keeping their order.
func NormalizeDomains(in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || seen[d] {
			continue
		}
		if !domainRe.MatchString(d) || len(d) > 253 {
			return nil, fmt.Errorf("%q: a domain such as contoso.com (ASCII; an international domain in its xn-- form)", d)
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) > MaxDomains {
		return nil, fmt.Errorf("at most %d domains", MaxDomains)
	}
	return out, nil
}
