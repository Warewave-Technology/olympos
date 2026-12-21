package displays

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/dashboards"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/promread"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// RootRoutes mounts the screens' API: pairing without a credential, the
// rest only with a display token (server.DisplayAuth). A session is never
// read here.
func (a *API) RootRoutes(r chi.Router) {
	r.Route(server.DisplayPath+"/api/v1", func(r chi.Router) {
		r.Post("/pair", a.startPairing)
		r.Get("/pair", a.pollPairing)
		r.Group(func(r chi.Router) {
			r.Use(server.DisplayAuth(a.ProxyHops, a.Check))
			r.Get("/me", a.me)
			r.Get("/screens/{i}/panels/{p}", a.panel)
			r.Get("/firing", a.firing)
		})
		r.NotFound(func(w http.ResponseWriter, _ *http.Request) { httpx.NotFound(w) })
		r.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
			httpx.Error(w, http.StatusMethodNotAllowed, "method not allowed")
		})
	})
	// Nothing else under /display/api is the SPA.
	r.Handle(server.DisplayPath+"/api/*", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { httpx.NotFound(w) }))
}

func (a *API) cookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: server.DisplayPath, HttpOnly: true, Secure: !a.InsecureCookies,
		SameSite: http.SameSiteStrictMode, MaxAge: int(maxAge.Seconds())})
}

func (a *API) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: server.DisplayPath, HttpOnly: true, Secure: !a.InsecureCookies,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// startPairing gives a screen a code to show, bound to a claim secret in
// its own cookie. At most CodesPerAddressHour codes per address an hour and
// MaxWaitingCodes waiting in all.
func (a *API) startPairing(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	addr := server.ClientAddr(r, a.ProxyHops)
	var mine, waiting int
	if err := a.DB.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE created_ip = $1 AND created_at > now() - interval '1 hour'),
			count(*) FILTER (WHERE code_hash IS NOT NULL AND expires_at > now())
		FROM display_pairings`, addr).Scan(&mine, &waiting); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if mine >= CodesPerAddressHour || waiting >= MaxWaitingCodes {
		w.Header().Set("Retry-After", "600")
		httpx.Error(w, http.StatusTooManyRequests, "Too many pairing codes were asked for. Try again later.")
		return
	}
	claim := random32()
	var code string
	var expires time.Time
	for range 5 {
		code = NewCode()
		err := a.DB.QueryRow(ctx, `INSERT INTO display_pairings (code_hash, claim_hash, created_ip, expires_at)
			VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING expires_at`,
			Hash(code), Hash(claim), addr, CodeLifetime.Seconds()).Scan(&expires)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			continue
		}
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		a.cookie(w, server.DisplayClaimCookie, claim, CodeLifetime+10*time.Minute)
		httpx.JSON(w, http.StatusCreated, map[string]any{"code": ShowCode(code), "expires_at": expires})
		return
	}
	httpx.Internal(w, r, a.Log, errors.New("no free pairing code"))
}

// pollPairing is the screen asking whether its code was entered. Once it
// was, this poll issues the display token in the display cookie: only the
// screen holding the claim cookie ever receives it, and only once.
func (a *API) pollPairing(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := r.Cookie(server.DisplayClaimCookie)
	if err != nil || c.Value == "" {
		httpx.JSON(w, http.StatusNotFound, map[string]any{"state": "unknown"})
		return
	}
	var state string
	err = store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		var pid uuid.UUID
		var displayID *uuid.UUID
		var ready bool
		var expires time.Time
		err := tx.QueryRow(ctx, `SELECT id, display_id, token_ready, expires_at FROM display_pairings WHERE claim_hash = $1 FOR UPDATE`,
			Hash(c.Value)).Scan(&pid, &displayID, &ready, &expires)
		if errors.Is(err, pgx.ErrNoRows) {
			state = "unknown"
			return nil
		}
		if err != nil {
			return err
		}
		if !ready || displayID == nil {
			if !a.now().Before(expires) {
				state = "expired"
			} else {
				state = "waiting"
			}
			return nil
		}
		tok := NewToken()
		tag, err := tx.Exec(ctx, `UPDATE displays SET token_hash = $2, token_expires_at = now() + make_interval(days => 90), updated_at = now()
			WHERE id = $1 AND token_hash IS NULL AND revoked_at IS NULL AND paired_at IS NOT NULL`, *displayID, Hash(tok))
		if err != nil {
			return err
		}
		// The claim is used whatever happens: it never issues a second token.
		if _, err := tx.Exec(ctx, `UPDATE display_pairings SET claim_hash = NULL, token_ready = false WHERE id = $1`, pid); err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			state = "unknown"
			return nil
		}
		state = "paired"
		a.cookie(w, server.DisplayCookie, tok, TokenLifetime)
		a.clearCookie(w, server.DisplayClaimCookie)
		return nil
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	switch state {
	case "paired", "waiting":
		httpx.JSON(w, http.StatusOK, map[string]any{"state": state})
	case "expired":
		httpx.JSON(w, http.StatusGone, map[string]any{"state": state})
	default:
		httpx.JSON(w, http.StatusNotFound, map[string]any{"state": state})
	}
}

// ---------------------------------------------------------------- the token

type displayKey struct{}

// screen is a display as the screens' routes see it, checked for this
// request.
type screen struct {
	*Display
	scope authz.Scope
}

func current(r *http.Request) *screen {
	s, _ := r.Context().Value(displayKey{}).(*screen)
	return s
}

// Check is the per-request check of a display token (server.DisplayCheck):
// known, not revoked and not expired; the address in the allowlist; the
// owner still holding operator on the display's scope (else the display is
// suspended: display.revoked, reason owner_access). last_seen is written at
// most once a minute.
func (a *API) Check(ctx context.Context, token, addr string) (context.Context, int, string) {
	d, err := scan(a.DB.QueryRow(ctx, `SELECT `+columns+` FROM displays WHERE token_hash = $1`, Hash(token)))
	if errors.Is(err, pgx.ErrNoRows) {
		return ctx, http.StatusUnauthorized, "This display is not paired, or it was revoked."
	}
	if err != nil {
		logger(a.Log).Error("display check", "err", err)
		return ctx, http.StatusInternalServerError, "internal error"
	}
	now := a.now()
	if d.RevokedAt != nil {
		return ctx, http.StatusUnauthorized, "This display was revoked."
	}
	if d.TokenExpiresAt == nil || !now.Before(*d.TokenExpiresAt) {
		return ctx, http.StatusUnauthorized, "This display's pairing expired; pair it again."
	}
	if !Allowed(d.IPAllowlist, addr) {
		return ctx, http.StatusForbidden, "This display may not be shown from this address."
	}
	scope, err := authz.ParseScope(d.Scope)
	owner, err2 := authz.LoadSubject(ctx, a.DB, d.OwnerID, a.Issuer)
	if err2 != nil {
		logger(a.Log).Error("display owner", "err", err2)
		return ctx, http.StatusInternalServerError, "internal error"
	}
	if err != nil || !owner.CanWithin(authz.PermOperate, scope) {
		if err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
			return Revoke(ctx, tx, d, nil, "Olympos", "owner_access")
		}); err != nil {
			logger(a.Log).Error("display suspend", "err", err)
		}
		return ctx, http.StatusUnauthorized, "This display was suspended: its owner no longer holds operator on its clusters."
	}
	if d.LastSeenAt == nil || now.Sub(*d.LastSeenAt) >= SeenEvery || d.LastSeenIP == nil || *d.LastSeenIP != addr {
		if _, err := a.DB.Exec(ctx, `UPDATE displays SET last_seen_at = now(), last_seen_ip = $2, offline_since = NULL
			WHERE id = $1 AND (last_seen_at IS NULL OR last_seen_at < now() - interval '1 minute' OR last_seen_ip IS DISTINCT FROM $2)`,
			d.ID, addr); err != nil {
			logger(a.Log).Warn("display last seen", "err", err)
		}
	}
	return context.WithValue(ctx, displayKey{}, &screen{Display: d, scope: scope}), 0, ""
}

// principal is who asks, for the per-principal share of a cluster's slots.
func (s *screen) principal() string { return "display:" + s.ID.String() }

// clusters are the clusters of the display's scope.
func (a *API) clusters(ctx context.Context, s *screen) ([]uuid.UUID, map[uuid.UUID]clusterInfo, error) {
	all, err := loadClusters(ctx, a.DB)
	if err != nil {
		return nil, nil, err
	}
	ids := []uuid.UUID{}
	for id, c := range all {
		if s.scope.Matches(c.Labels) {
			ids = append(ids, id)
		}
	}
	return ids, all, nil
}

// MeItem is a playlist item as the screen reads it.
type MeItem struct {
	Item
	ClusterName string `json:"cluster_name,omitempty"`
}

// me is the display's name, rotation, playlist and the definitions of its
// dashboards: everything the screen draws, nothing it may choose.
func (a *API) me(w http.ResponseWriter, r *http.Request) {
	s := current(r)
	_, all, err := a.clusters(r.Context(), s)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	items := make([]MeItem, 0, len(s.Playlist))
	defs := map[string]*dashboards.Dashboard{}
	for _, it := range s.Playlist {
		mi := MeItem{Item: it}
		if it.Cluster != nil {
			mi.ClusterName = all[*it.Cluster].Name
		}
		if d, ok := a.Set.Get(it.Dashboard); ok {
			defs[d.ID] = d
		}
		items = append(items, mi)
	}
	a.keepCookie(w, r, s)
	httpx.JSON(w, http.StatusOK, map[string]any{"id": s.ID, "name": s.Name, "rotation_seconds": s.RotationSeconds,
		"expires_at": s.TokenExpiresAt, "playlist": items, "dashboards": defs})
}

// keepCookie sets the display cookie again, same token, to last until the
// token's expiry on the server. The cookie was set for 90 days at pairing;
// without this a renewed display would still lose its cookie then. The
// screen reads /me every minute, so a renewal reaches it within one.
func (a *API) keepCookie(w http.ResponseWriter, r *http.Request, s *screen) {
	c, err := r.Cookie(server.DisplayCookie)
	if err != nil || c.Value != server.DisplayToken(r) || s.TokenExpiresAt == nil {
		return // a bearer token, not a cookie
	}
	if left := s.TokenExpiresAt.Sub(a.now()); left > 0 {
		a.cookie(w, server.DisplayCookie, c.Value, left)
	}
}

// panel reads one panel of one playlist item. The dashboard, its
// variables, the cluster and the range are the item's; the request names
// only which item and which panel. A cluster that left the display's scope
// since it was saved answers 403.
func (a *API) panel(w http.ResponseWriter, r *http.Request) {
	s := current(r)
	i, err := strconv.Atoi(chi.URLParam(r, "i"))
	if err != nil || i < 0 || i >= len(s.Playlist) || r.URL.RawQuery != "" {
		httpx.Forbidden(w, "Not on this display's playlist.")
		return
	}
	it := s.Playlist[i]
	d, ok := a.Set.Get(it.Dashboard)
	if !ok {
		httpx.Forbidden(w, "Not on this display's playlist.")
		return
	}
	p, ok := d.Panel(chi.URLParam(r, "p"))
	if !ok {
		httpx.Forbidden(w, "Not on this display's playlist.")
		return
	}
	vals, err := dashboards.CheckValues(d, it.Variables)
	if err != nil {
		httpx.Forbidden(w, "This playlist item's variables are no longer valid; edit the display.")
		return
	}
	rng, ok := Ranges[it.Range]
	if !ok {
		rng = 6 * time.Hour
	}
	now := a.now()
	from, to := now.Add(-rng), now
	ids, all, err := a.clusters(r.Context(), s)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	req := dashboards.PanelRequest{Dashboard: d, Panel: p, Principal: s.principal(), From: from, To: to, Values: vals}
	if d.Layout == "tv" {
		clusters, err := a.Dash.FanClusters(r.Context(), ids)
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		httpx.JSON(w, http.StatusOK, dashboards.RunFanPanel(r.Context(), a.Dash.Reader, req, clusters))
		return
	}
	if it.Cluster == nil {
		httpx.Forbidden(w, "Not on this display's playlist.")
		return
	}
	c, ok := all[*it.Cluster]
	if !ok || !s.scope.Matches(c.Labels) {
		httpx.Forbidden(w, fmt.Sprintf("The cluster of item %d is outside the clusters this display may show.", i+1))
		return
	}
	req.Cluster = *it.Cluster
	data, err := dashboards.RunPanel(r.Context(), a.Dash.Reader, req)
	if err != nil {
		promread.WriteError(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, data)
}

// firing is Firing now on the display's scope.
func (a *API) firing(w http.ResponseWriter, r *http.Request) {
	s := current(r)
	ids, _, err := a.clusters(r.Context(), s)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	out, err := a.Dash.Firing(r.Context(), ids, s.principal())
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}
