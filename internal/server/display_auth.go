package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/Warewave-Technology/olympos/internal/httpx"
)

// Displays (SPEC §23.8, docs/security-model.md › Displays) are a principal
// that is not a person: a paired screen with a token that reads only its
// playlist through /display/api/v1. This file keeps the two halves of that
// boundary together: /api/v1 refuses any request that carries a display
// credential, and the display routes accept nothing but a display token.
const (
	// DisplayCookie holds a paired screen's token (HttpOnly, Secure,
	// SameSite=Strict, Path=/display).
	DisplayCookie = "olympos_display"
	// DisplayClaimCookie holds the claim secret of the screen's pairing
	// code (10 minutes, Path=/display).
	DisplayClaimCookie = "olympos_display_claim"
	// DisplayTokenPrefix starts every display token.
	DisplayTokenPrefix = "olyd1_"
	// DisplayPath is where the display page and its API live.
	DisplayPath = "/display"
)

// RootModule is a module with routes outside /api/v1, mounted at the root
// before the SPA (the display API).
type RootModule interface {
	RootRoutes(r chi.Router)
}

// bearer is the token of an Authorization: Bearer header.
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// HasDisplayCredential reports whether r carries a display credential: the
// display cookie (whatever its value) or a bearer token with the display
// prefix. /api/v1 answers 403 to such a request before it reads a session.
func HasDisplayCredential(r *http.Request) bool {
	if _, err := r.Cookie(DisplayCookie); err == nil {
		return true
	}
	return strings.HasPrefix(bearer(r), DisplayTokenPrefix)
}

// DisplayToken is the display token r carries, from the cookie or a bearer
// header; "" when there is none or it does not have the prefix.
func DisplayToken(r *http.Request) string {
	if c, err := r.Cookie(DisplayCookie); err == nil && strings.HasPrefix(c.Value, DisplayTokenPrefix) {
		return c.Value
	}
	if t := bearer(r); strings.HasPrefix(t, DisplayTokenPrefix) {
		return t
	}
	return ""
}

// refuseDisplays is the first check of /api/v1: a display never reaches
// it, whatever else the request carries.
func refuseDisplays(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if HasDisplayCredential(r) {
			httpx.Error(w, http.StatusForbidden, "a display cannot use this API")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// DisplayCheck looks a display token up for one request from addr (the
// client address as listen.trustedProxyHops reads it). It returns the
// context to serve the request with, or the status and message to refuse
// it with.
type DisplayCheck func(ctx context.Context, token, addr string) (context.Context, int, string)

// DisplayAuth is the display middleware: 401 to a request without a display
// token, else whatever check decides. A session cookie is never read.
func DisplayAuth(hops int, check DisplayCheck) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := DisplayToken(r)
			if tok == "" {
				httpx.Error(w, http.StatusUnauthorized, "not a paired display")
				return
			}
			ctx, code, msg := check(r.Context(), tok, clientAddr(r, hops))
			if code != 0 {
				httpx.Error(w, code, msg)
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClientAddr is the address a request comes from, hops proxies in front
// (listen.trustedProxyHops), as the sign-in limits read it.
func ClientAddr(r *http.Request, hops int) string { return clientAddr(r, hops) }
