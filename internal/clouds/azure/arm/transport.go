package arm

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// This is the only file in internal/clouds that builds an http.Transport
// (TestNoOtherHTTPClient). Both transports below are round trippers, never
// clients, so a redirect is never followed: it comes back as a response.

// NonRetriable tells azcore's retry policy not to try a refused request
// again.
func (*Refused) NonRetriable() {}

// newHTTPTransport is the transport under both guards.
func newHTTPTransport() http.RoundTripper {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
	}
}

// guard is the ARM transport: Check, then the inner round tripper.
type guard struct {
	inner http.RoundTripper
	oid   func() string
}

// Do implements azcore's policy.Transporter.
func (g guard) Do(req *http.Request) (*http.Response, error) {
	if err := Check(req, g.oid()); err != nil {
		return nil, err
	}
	return g.inner.RoundTrip(req)
}

// AuthorityHost is the Entra host tokens come from (public cloud).
const AuthorityHost = "login.microsoftonline.com"

// imdsHost is the managed identity endpoint of Azure VMs and AKS nodes.
const imdsHost = "169.254.169.254"

// TokenTransport is the transport of azidentity's own client: HTTPS to the
// Entra authority, and for a managed identity the endpoint the host gives
// (IMDS, or IDENTITY_ENDPOINT / MSI_ENDPOINT on App Service and Container
// Apps). Anything else is refused. inner nil is the package's transport.
func TokenTransport(inner http.RoundTripper) interface {
	Do(*http.Request) (*http.Response, error)
} {
	if inner == nil {
		inner = newHTTPTransport()
	}
	t := tokenGuard{inner: inner}
	for _, env := range []string{"IDENTITY_ENDPOINT", "MSI_ENDPOINT"} {
		if u, err := url.Parse(os.Getenv(env)); err == nil && u.Host != "" {
			t.endpoints = append(t.endpoints, u.Scheme+"://"+u.Host)
		}
	}
	return t
}

type tokenGuard struct {
	inner     http.RoundTripper
	endpoints []string // scheme://host of a managed identity endpoint the host set
}

func (g tokenGuard) Do(req *http.Request) (*http.Response, error) {
	if err := g.check(req); err != nil {
		return nil, err
	}
	return g.inner.RoundTrip(req)
}

func (g tokenGuard) check(req *http.Request) error {
	u := req.URL
	refuse := func(why string) error {
		return &Refused{Method: req.Method, URL: (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String(), Why: why}
	}
	if u.User != nil || (req.Host != "" && req.Host != u.Host) {
		return refuse("user info or Host header")
	}
	if req.Method != http.MethodGet && req.Method != http.MethodPost {
		return refuse("token requests are GET or POST")
	}
	switch {
	case u.Scheme == "https" && u.Hostname() == AuthorityHost && (u.Port() == "" || u.Port() == "443"):
		return nil
	case u.Scheme == "http" && u.Host == imdsHost && strings.HasPrefix(u.Path, "/metadata/identity/"):
		return nil
	}
	for _, e := range g.endpoints {
		if u.Scheme+"://"+u.Host == e {
			return nil
		}
	}
	return refuse("not the Entra authority or the managed identity endpoint")
}
