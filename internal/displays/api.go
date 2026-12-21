package displays

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/time/rate"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/dashboards"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves the operators' displays under /api/v1/metrics/displays
// (mounted through promread.API.More) and the screens' API under
// /display/api/v1 (RootRoutes). An operator creates, pairs, renews, edits
// and revokes their own displays within their grant; an admin sees and
// revokes all.
type API struct {
	DB   *store.DB
	Log  *slog.Logger
	Set  *dashboards.Set
	Dash *dashboards.API
	// Issuer is the install's sign-in issuer, for the owner's grants.
	Issuer string
	// ProxyHops is listen.trustedProxyHops, for the client address.
	ProxyHops int
	// InsecureCookies drops Secure from the cookies (dev over http only).
	InsecureCookies bool
	Now             func() time.Time

	mu      sync.Mutex
	entries map[uuid.UUID]*rate.Limiter
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Routes is empty: the operators' routes are under /metrics (Mount) and the
// screens' outside /api/v1 (RootRoutes).
func (a *API) Routes(chi.Router) {}

// Mount adds the operators' routes to the /metrics group.
func (a *API) Mount(r chi.Router) {
	r.Get("/displays", a.list)
	r.Post("/displays", a.create)
	r.Get("/displays/{id}", a.get)
	r.Put("/displays/{id}", a.update)
	r.Delete("/displays/{id}", a.remove)
	r.Post("/displays/{id}/pair", a.pair)
	r.Post("/displays/{id}/renew", a.renew)
	r.Post("/displays/{id}/revoke", a.revoke)
}

// View is a display as the list and the editor show it.
type View struct {
	*Display
	Status       string            `json:"status"`
	OwnerName    string            `json:"owner_name"`
	PairedByName *string           `json:"paired_by_name"`
	CanManage    bool              `json:"can_manage"`
	ClusterNames map[string]string `json:"cluster_names"`
}

func (a *API) operator(w http.ResponseWriter, r *http.Request) (*authz.Subject, bool) {
	sub := httpx.Subject(r)
	if !sub.CanAny(authz.PermOperate) {
		httpx.Forbidden(w, "Displays need the operator role.")
		return nil, false
	}
	return sub, true
}

// mayManage: the owner (its creator, or whoever paired it last), or an
// admin. A creator who is no longer the owner does not (docs/security-model.md
// › Displays: "revoked at once by its operator or any admin").
func mayManage(sub *authz.Subject, d *Display) bool {
	return sub.CanGlobal(authz.PermAdmin) || sub.Principal.ID == d.OwnerID
}

func names(ctx context.Context, q store.Querier, ids []uuid.UUID) (map[uuid.UUID]string, error) {
	out := map[uuid.UUID]string{}
	rows, err := q.Query(ctx, `SELECT id, COALESCE(NULLIF(display_name_snapshot, ''), NULLIF(upn_snapshot, ''), subject)
		FROM principals WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var n string
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

func (a *API) views(ctx context.Context, sub *authz.Subject, ds []*Display) ([]View, error) {
	var ids []uuid.UUID
	for _, d := range ds {
		ids = append(ids, d.OwnerID)
		if d.PairedBy != nil {
			ids = append(ids, *d.PairedBy)
		}
	}
	who, err := names(ctx, a.DB, ids)
	if err != nil {
		return nil, err
	}
	clusters, err := loadClusters(ctx, a.DB)
	if err != nil {
		return nil, err
	}
	now := a.now()
	out := make([]View, 0, len(ds))
	for _, d := range ds {
		v := View{Display: d, Status: d.Status(now), OwnerName: who[d.OwnerID], CanManage: mayManage(sub, d), ClusterNames: map[string]string{}}
		if d.PairedBy != nil {
			n := who[*d.PairedBy]
			v.PairedByName = &n
		}
		for _, it := range d.Playlist {
			if it.Cluster != nil {
				v.ClusterNames[it.Cluster.String()] = clusters[*it.Cluster].Name
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	sub, ok := a.operator(w, r)
	if !ok {
		return
	}
	q := `SELECT ` + columns + ` FROM displays`
	args := []any{}
	if !sub.CanGlobal(authz.PermAdmin) {
		q += ` WHERE owner_id = $1`
		args = append(args, sub.Principal.ID)
	}
	rows, err := a.DB.Query(r.Context(), q+` ORDER BY name, id`, args...)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	var ds []*Display
	for rows.Next() {
		d, err := scan(rows)
		if err != nil {
			rows.Close()
			httpx.Internal(w, r, a.Log, err)
			return
		}
		ds = append(ds, d)
	}
	rows.Close()
	out, err := a.views(r.Context(), sub, ds)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out})
}

// load reads the display of {id} for someone who may manage it; another
// operator's display is 404.
func (a *API) load(w http.ResponseWriter, r *http.Request) (*authz.Subject, *Display, bool) {
	sub, ok := a.operator(w, r)
	if !ok {
		return nil, nil, false
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return nil, nil, false
	}
	d, err := Get(r.Context(), a.DB, id)
	if errors.Is(err, store.ErrNotFound) || err == nil && !mayManage(sub, d) {
		httpx.NotFound(w)
		return nil, nil, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return nil, nil, false
	}
	return sub, d, true
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	sub, d, ok := a.load(w, r)
	if !ok {
		return
	}
	out, err := a.views(r.Context(), sub, []*Display{d})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out[0])
}

func (a *API) owner(ctx context.Context, id uuid.UUID) (*authz.Subject, error) {
	return authz.LoadSubject(ctx, a.DB, id, a.Issuer)
}

func (a *API) input(w http.ResponseWriter, r *http.Request, sub, owner *authz.Subject) (*Input, bool) {
	var in Input
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid JSON")
		return nil, false
	}
	_, errs, err := Check(r.Context(), a.DB, a.Set, &in, sub, owner)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return nil, false
	}
	if len(errs) > 0 {
		httpx.FieldErrors(w, "Check the display.", errs)
		return nil, false
	}
	return &in, true
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	sub, ok := a.operator(w, r)
	if !ok {
		return
	}
	in, ok := a.input(w, r, sub, nil)
	if !ok {
		return
	}
	playlist, _ := json.Marshal(in.Playlist)
	var id uuid.UUID
	err := store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `INSERT INTO displays (name, playlist, rotation_seconds, scope, ip_allowlist, created_by, owner_id)
			VALUES ($1, $2, $3, $4, $5::text[]::cidr[], $6, $6) RETURNING id`, in.Name, playlist, in.RotationSeconds, in.Scope,
			in.IPAllowlist, sub.Principal.ID).Scan(&id); err != nil {
			return err
		}
		d, err := Get(r.Context(), tx, id)
		if err != nil {
			return err
		}
		return record(r.Context(), tx, httpx.ActorID(r), "display.created", d, map[string]any{"scope": in.Scope, "items": len(in.Playlist)})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	d, err := Get(r.Context(), a.DB, id)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	out, err := a.views(r.Context(), sub, []*Display{d})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, out[0])
}

func (a *API) update(w http.ResponseWriter, r *http.Request) {
	sub, d, ok := a.load(w, r)
	if !ok {
		return
	}
	owner, err := a.owner(r.Context(), d.OwnerID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	in, ok := a.input(w, r, sub, owner)
	if !ok {
		return
	}
	playlist, _ := json.Marshal(in.Playlist)
	err = store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE displays SET name = $2, playlist = $3, rotation_seconds = $4, scope = $5,
			ip_allowlist = $6::text[]::cidr[], updated_at = now() WHERE id = $1`, d.ID, in.Name, playlist, in.RotationSeconds, in.Scope,
			in.IPAllowlist); err != nil {
			return err
		}
		d.Name = in.Name
		return record(r.Context(), tx, httpx.ActorID(r), "display.updated", d, map[string]any{"scope": in.Scope, "items": len(in.Playlist)})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.get(w, r)
}

func (a *API) remove(w http.ResponseWriter, r *http.Request) {
	sub, d, ok := a.load(w, r)
	if !ok {
		return
	}
	err := store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		// Its pairing rows outlive it, for the codes-per-address limit.
		if err := DetachPairings(r.Context(), tx, d.ID, uuid.Nil); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM displays WHERE id = $1`, d.ID); err != nil {
			return err
		}
		if err := record(r.Context(), tx, httpx.ActorID(r), "display.deleted", d, nil); err != nil {
			return err
		}
		// A screen that held a token loses it: say so where revokes go.
		if !d.hasToken || d.RevokedAt != nil {
			return nil
		}
		return emit(r.Context(), tx, notify.DisplayRevoked, d.ID.String()+":deleted", fmt.Sprintf("Display revoked: %s (deleted)", d.Name),
			map[string]string{"display": d.Name, "reason": "deleted", "by": displayName(sub)})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// allowEntry takes one of an operator's pairing code entries of this
// minute.
func (a *API) allowEntry(who uuid.UUID) (time.Duration, bool) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.entries == nil || len(a.entries) > 1000 {
		a.entries = map[uuid.UUID]*rate.Limiter{}
	}
	l, ok := a.entries[who]
	if !ok {
		l = rate.NewLimiter(rate.Every(time.Minute/EntriesPerMinute), EntriesPerMinute)
		a.entries[who] = l
	}
	res := l.ReserveN(now, 1)
	if d := res.DelayFrom(now); d > 0 {
		res.CancelAt(now)
		return d, false
	}
	return 0, true
}

func displayName(sub *authz.Subject) string {
	if sub.Principal.DisplayName != "" {
		return sub.Principal.DisplayName
	}
	if sub.Principal.UPN != "" {
		return sub.Principal.UPN
	}
	return sub.Principal.Subject
}

// errNoScreen: no screen waits with the code typed. It says nothing more,
// whatever the reason (unknown, expired, used, malformed).
var errNoScreen = errors.New("no screen is waiting with this code")

// pair claims a screen's code for the display: the screen's next poll
// takes its token. Whoever pairs holds operator on the display's scope and
// becomes its owner; a display suspended because its owner lost access is
// paired again only by an admin.
func (a *API) pair(w http.ResponseWriter, r *http.Request) {
	sub, d, ok := a.load(w, r)
	if !ok {
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if wait, ok := a.allowEntry(sub.Principal.ID); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		httpx.Error(w, http.StatusTooManyRequests, fmt.Sprintf("At most %d codes a minute. Try again in a moment.", EntriesPerMinute))
		return
	}
	isAdmin := sub.CanGlobal(authz.PermAdmin)
	if d.RevokedReason != nil && *d.RevokedReason == "owner_access" && !isAdmin {
		httpx.Forbidden(w, "This display was suspended because its owner lost operator on its clusters; an admin pairs it again.")
		return
	}
	scope, err := authz.ParseScope(d.Scope)
	if err != nil || !sub.CanWithin(authz.PermOperate, scope) {
		httpx.Forbidden(w, "Pairing needs operator on every cluster this display may show.")
		return
	}
	code, valid := NormalizeCode(in.Code)
	err = store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		var pid uuid.UUID
		err := errNoScreen
		if valid {
			err = tx.QueryRow(r.Context(), `SELECT id FROM display_pairings
				WHERE code_hash = $1 AND expires_at > now() AND display_id IS NULL FOR UPDATE`, Hash(code)).Scan(&pid)
			if errors.Is(err, pgx.ErrNoRows) {
				err = errNoScreen
			}
		}
		if err != nil {
			return err
		}
		var screenIP string
		if err := tx.QueryRow(r.Context(), `UPDATE display_pairings SET display_id = $2, token_ready = true, code_hash = NULL WHERE id = $1
			RETURNING created_ip`, pid, d.ID).Scan(&screenIP); err != nil {
			return err
		}
		// The token of a screen paired before ends now; another pairing
		// of the display that waits is dropped.
		if err := DetachPairings(r.Context(), tx, d.ID, pid); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE displays SET token_hash = NULL, token_expires_at = NULL, paired_at = now(), paired_by = $2,
			owner_id = $2, revoked_at = NULL, revoked_reason = NULL, offline_since = NULL, last_seen_at = NULL, last_seen_ip = NULL,
			updated_at = now() WHERE id = $1`, d.ID, sub.Principal.ID); err != nil {
			return err
		}
		if err := record(r.Context(), tx, httpx.ActorID(r), "display.paired", d, map[string]any{"scope": d.Scope, "address": screenIP}); err != nil {
			return err
		}
		by := displayName(sub)
		var playlist []string
		for _, it := range d.Playlist {
			playlist = append(playlist, it.Dashboard)
		}
		return emit(r.Context(), tx, notify.DisplayPaired, d.ID.String()+":"+pid.String(), fmt.Sprintf("Display paired: %s by %s", d.Name, by),
			map[string]string{"display": d.Name, "scope": d.Scope, "playlist": strings.Join(playlist, ", "), "address": screenIP,
				"expires": a.now().Add(TokenLifetime).Format("2006-01-02"), "by": by})
	})
	if errors.Is(err, errNoScreen) {
		// Each entry is in the activity log, the wrong ones too.
		if err := record(r.Context(), a.DB, httpx.ActorID(r), "display.pair_failed", d, nil); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		httpx.FieldErrors(w, "No screen is waiting with this code.", map[string]string{"code": "No screen is waiting with this code. Check it on the screen; a code lasts 10 minutes."})
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.get(w, r)
}

func (a *API) renew(w http.ResponseWriter, r *http.Request) {
	sub, d, ok := a.load(w, r)
	if !ok {
		return
	}
	if d.Status(a.now()) == "revoked" || d.PairedAt == nil || !d.hasToken {
		httpx.Error(w, http.StatusConflict, "Only a paired display is renewed; pair this one instead.")
		return
	}
	err := store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		var until time.Time
		if err := tx.QueryRow(r.Context(), `UPDATE displays SET token_expires_at = now() + make_interval(days => 90), updated_at = now()
			WHERE id = $1 RETURNING token_expires_at`, d.ID).Scan(&until); err != nil {
			return err
		}
		if err := record(r.Context(), tx, httpx.ActorID(r), "display.renewed", d, map[string]any{"until": until}); err != nil {
			return err
		}
		by := displayName(sub)
		return emit(r.Context(), tx, notify.DisplayRenewed, d.ID.String()+":"+until.Format(time.RFC3339),
			fmt.Sprintf("Display renewed: %s until %s", d.Name, until.Format("2006-01-02")),
			map[string]string{"display": d.Name, "expires": until.Format("2006-01-02"), "by": by})
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.get(w, r)
}

func (a *API) revoke(w http.ResponseWriter, r *http.Request) {
	sub, d, ok := a.load(w, r)
	if !ok {
		return
	}
	if d.RevokedAt != nil {
		a.get(w, r)
		return
	}
	reason := "operator"
	if sub.Principal.ID != d.OwnerID && sub.CanGlobal(authz.PermAdmin) {
		reason = "admin"
	}
	err := store.Tx(r.Context(), a.DB, func(tx pgx.Tx) error {
		return Revoke(r.Context(), tx, d, httpx.ActorID(r), displayName(sub), reason)
	})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.get(w, r)
}
