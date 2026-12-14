package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/time/rate"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/environment"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Applier writes a plan to the vault (implemented by internal/vaults). It
// returns the writes that reached Vault even when it fails part-way, and
// errors that are *SafeError when their message may be shown.
type Applier interface {
	Apply(ctx context.Context, vaultID uuid.UUID, writes []Write) ([]Applied, error)
}

// DefaultTTL is the change request lifetime when none is configured (§11.4).
const DefaultTTL = 72 * time.Hour

// applyTimeout bounds the Vault calls of one approval.
const applyTimeout = 90 * time.Second

// API serves /change-requests.
type API struct {
	DB       *store.DB
	Log      *slog.Logger
	Envelope *secrets.Envelope
	HMAC     *secrets.Fingerprinter
	Applier  Applier
	// Inspector reads KV metadata for ReconcileApplying (optional).
	Inspector Inspector
	TTL       time.Duration
	Now       func() time.Time
	// OnApplied is called after a commit in which Vault was written (e.g. to
	// refresh the index of that vault). Optional.
	OnApplied func(vaultID uuid.UUID)

	// Faults is fault injection for tests only (nil in production).
	Faults *Faults

	// preview holds the preflight limit of each principal (in memory, per
	// server process).
	previewMu sync.Mutex
	preview   map[uuid.UUID]*previewState
}

// Preflight limit, counted in values fingerprinted: a bucket of 50 (one
// full draft, MaxItems) and one value back every 2 s, 30 a minute
// (docs/security-review-v0.8.md, finding 1). A draft without a new value
// counts as one.
const (
	previewEvery = 2 * time.Second
	previewBurst = MaxItems
	// previewRowEvery: over the limit, at most one cr.preflight row with
	// the outcome rate_limited per principal in this time (finding 3).
	previewRowEvery = time.Minute
)

type previewState struct {
	lim     *rate.Limiter
	refused int       // calls refused since the last rate_limited row
	lastRow time.Time // when the last rate_limited row was written
}

// previewDecision is the limiter's answer to one preflight call.
type previewDecision struct {
	ok   bool
	wait time.Duration // refused: until the draft's values fit
	// row > 0: a rate_limited row is due, counting row refused calls (this
	// one included); prevRow is the time of the one before, for undo.
	row     int
	prevRow time.Time
}

// previewCost is what a draft costs: the number of values preflight would
// fingerprint, at least one.
func previewCost(items []Item) int {
	n := 0
	for _, it := range items {
		if it.Op == OpCreate || it.Op == OpReplace {
			n++
		}
	}
	return max(n, 1)
}

// allowPreview spends n tokens of the principal, if it has them.
func (a *API) allowPreview(principal uuid.UUID, n int, now time.Time) previewDecision {
	a.previewMu.Lock()
	defer a.previewMu.Unlock()
	if a.preview == nil {
		a.preview = map[uuid.UUID]*previewState{}
	}
	st := a.preview[principal]
	if st == nil {
		st = &previewState{lim: rate.NewLimiter(rate.Every(previewEvery), previewBurst)}
		a.preview[principal] = st
	}
	if st.lim.AllowN(now, n) {
		return previewDecision{ok: true}
	}
	need := float64(n) - st.lim.TokensAt(now)
	d := previewDecision{wait: time.Duration(math.Ceil(need * float64(previewEvery)))}
	st.refused++
	if st.lastRow.IsZero() || now.Sub(st.lastRow) >= previewRowEvery {
		d.row, d.prevRow = st.refused, st.lastRow
		st.refused, st.lastRow = 0, now
	}
	return d
}

// unrecordPreview gives back a due row that was not written: its count
// goes to the next one.
func (a *API) unrecordPreview(principal uuid.UUID, d previewDecision) {
	a.previewMu.Lock()
	defer a.previewMu.Unlock()
	if st := a.preview[principal]; st != nil {
		st.refused += d.row
		st.lastRow = d.prevRow
	}
}

// Faults stops an apply where a crash would: BeforeVault right before the
// Vault call, AfterVault right after it (before transaction 2).
type Faults struct {
	BeforeVault, AfterVault func() error
}

// Routes mounts the module under /api/v1.
func (a *API) Routes(r chi.Router) {
	r.Get("/change-requests", a.list)
	r.Post("/change-requests", a.create)
	r.Post("/change-requests/preflight", a.preflight)
	r.Get("/change-requests/{id}", a.get)
	r.Post("/change-requests/{id}/approve", a.approve)
	r.Post("/change-requests/{id}/reject", a.reject)
	r.Post("/change-requests/{id}/cancel", a.cancel)
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *API) ttl() time.Duration {
	if a.TTL > 0 {
		return a.TTL
	}
	return DefaultTTL
}

// Link is the UI path of a change request (notifications carry links only).
func Link(id uuid.UUID) string { return "/approvals/" + id.String() }

// ---------------------------------------------------------------- input

// secretValue decodes a JSON string into bytes so the plaintext can be
// zeroed after sealing (best effort: the request body buffer is not ours).
type secretValue []byte

func (s *secretValue) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return errors.New("value must be a string")
	}
	*s = []byte(str)
	return nil
}

type itemInput struct {
	Mount       string       `json:"mount"`
	Path        string       `json:"path"`
	Key         string       `json:"key"`
	Op          string       `json:"op"`
	Value       *secretValue `json:"value"`
	BaseVersion int          `json:"base_version"`
	Versions    []int        `json:"versions"`
}

type createInput struct {
	VaultID             uuid.UUID   `json:"vault_id"`
	Justification       string      `json:"justification"`
	Items               []itemInput `json:"items"`
	ProductionConfirmed bool        `json:"production_confirmed"`
	ReuseAcknowledged   bool        `json:"reuse_acknowledged"`
}

func zeroItems(items []Item) {
	for i := range items {
		secrets.Zero(items[i].Value)
	}
}

// ---------------------------------------------------------------- handlers

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	sub := httpx.Subject(r)
	q := r.URL.Query()
	f := Filter{Status: q.Get("status"), WaitingForMe: q.Get("waiting_for_me") == "true"}
	if q.Get("mine") == "true" {
		id := sub.Principal.ID
		f.MakerID = &id
	}
	if v := q.Get("vault_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			httpx.FieldErrors(w, "invalid filter", map[string]string{"vault_id": "must be a UUID"})
			return
		}
		f.VaultID = &id
	}
	if f.WaitingForMe {
		f.Status = string(StatusPending)
	}
	f.Limit = httpx.IntQuery(r, "limit", 200)
	items, err := ListRequests(r.Context(), a.DB, sub, f, a.now())
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	cr, err := GetRequest(r.Context(), a.DB, httpx.Subject(r), id, a.now())
	if errors.Is(err, store.ErrNotFound) {
		httpx.NotFound(w)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, cr)
}

// reasonPathLocked: the one-open-request-per-path rule.
const reasonPathLocked = "Another change request is open on this secret"

// draft is a decoded and validated create (or preflight) body. zero wipes
// its plaintext values.
type draft struct {
	sub   *authz.Subject
	in    createInput
	items []Item
	v     VaultInfo
}

func (d *draft) zero() {
	zeroItems(d.items)
	for _, x := range d.in.Items {
		if x.Value != nil {
			secrets.Zero(*x.Value)
		}
	}
}

// decodeDraft decodes and validates a create body: the vault is visible to
// the caller, the caller may open requests on it, it is configured, and
// the items pass ValidateItems and Plan. withJustification validates the
// justification too (create); preflight ignores it, because the review
// screen runs it before *Why* is written. gate, when set, runs after the
// body is decoded and before the vault is loaded; on false it has written
// the answer. On false the answer is written and the values are zeroed; on
// true the caller must call zero.
func (a *API) decodeDraft(w http.ResponseWriter, r *http.Request, withJustification bool, gate func(*draft) bool) (d *draft, ok bool) {
	d = &draft{sub: httpx.Subject(r)}
	defer func() {
		if !ok {
			d.zero()
		}
	}()
	if err := httpx.Decode(r, &d.in); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid JSON body")
		return d, false
	}
	d.items = make([]Item, len(d.in.Items))
	for i, x := range d.in.Items {
		d.items[i] = Item{Mount: x.Mount, Path: x.Path, Key: x.Key, Op: Op(x.Op), BaseVersion: x.BaseVersion, Versions: x.Versions}
		if x.Value != nil {
			d.items[i].Value = []byte(*x.Value)
		}
	}
	if gate != nil && !gate(d) {
		return d, false
	}
	v, err := LoadVault(r.Context(), a.DB, d.in.VaultID)
	if errors.Is(err, store.ErrNotFound) || err == nil && !d.sub.Can(authz.PermRead, v.Labels) {
		httpx.NotFound(w)
		return d, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return d, false
	}
	d.v = v
	if err := CheckOpen(d.sub, v.Labels); err != nil {
		httpx.Forbidden(w, err.Error())
		return d, false
	}
	if v.Status != "configured" {
		httpx.Error(w, http.StatusConflict, "this vault is not configured")
		return d, false
	}
	fields := ValidateItems(d.items, v.Mounts)
	if withJustification {
		if msg := ValidateJustification(d.in.Justification); msg != "" {
			fields["justification"] = msg
		}
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "invalid change request", fields)
		return d, false
	}
	if _, err := Plan(d.items); err != nil {
		httpx.FieldErrors(w, "invalid change request", map[string]string{"items": err.Error()})
		return d, false
	}
	return d, true
}

// vaultUnreachable answers 503 vault_unreachable. The error is the
// inspector's (sanitized, no values) and is logged with the vault only.
func (a *API) vaultUnreachable(w http.ResponseWriter, v VaultInfo, err error) {
	a.Log.Warn("change request checks: vault unreachable", "vault_id", v.ID, "err", err)
	httpx.JSON(w, http.StatusServiceUnavailable, map[string]any{
		"error": "The vault cannot be reached right now; try again in a moment", "code": "vault_unreachable"})
}

// preflight runs the checks of a draft without sealing or storing it. Its
// only writes are an activity row (no value, no fingerprint) and the rate
// limiter's state. The limiter runs before the vault is loaded.
func (a *API) preflight(w http.ResponseWriter, r *http.Request) {
	d, ok := a.decodeDraft(w, r, false, func(d *draft) bool { return a.previewGate(w, r, d) })
	if !ok {
		return
	}
	defer d.zero()
	ctx := r.Context()
	keys := make([]map[string]any, len(d.items))
	for i, it := range d.items {
		keys[i] = map[string]any{"key": it.Key, "op": it.Op}
	}
	record := func(outcome string, failed []string) error {
		return httpx.Record(r, a.DB, "cr.preflight", "vault", d.v.ID.String(), &d.v.ClusterID, map[string]any{
			"mount": d.items[0].Mount, "path": d.items[0].Path, "keys": keys, "outcome": outcome, "failed": failed})
	}
	now := a.now()
	pf, err := a.runChecks(ctx, d.sub, d.v, d.items, now)
	d.zero()
	if errors.Is(err, errVaultUnreachable) {
		a.vaultUnreachable(w, d.v, err)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	outcome := "ok"
	if !pf.OK {
		outcome = "blocked"
	}
	if err := record(outcome, pf.failed()); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, pf)
}

// previewGate spends the draft's values from the principal's preflight
// limit. Over it, it answers 429 rate_limited and, at most once a minute
// per principal, writes a cr.preflight row with the outcome rate_limited and
// the number of calls refused since the last one (no key, no value). The
// row goes to the draft's vault only when the caller may open requests on
// it; otherwise its count waits for the next row.
func (a *API) previewGate(w http.ResponseWriter, r *http.Request, d *draft) bool {
	n := previewCost(d.items)
	if n > previewBurst {
		return true // more items than a request may hold: ValidateItems refuses it
	}
	principal := d.sub.Principal.ID
	dec := a.allowPreview(principal, n, a.now())
	if dec.ok {
		return true
	}
	if dec.row > 0 {
		v, err := LoadVault(r.Context(), a.DB, d.in.VaultID)
		switch {
		case err == nil && d.sub.Can(authz.PermRead, v.Labels) && CheckOpen(d.sub, v.Labels) == nil:
			if err := httpx.Record(r, a.DB, "cr.preflight", "vault", v.ID.String(), &v.ClusterID, map[string]any{
				"outcome": "rate_limited", "failed": []string{}, "refused": dec.row}); err != nil {
				a.unrecordPreview(principal, dec)
				httpx.Internal(w, r, a.Log, err)
				return false
			}
		case err != nil && !errors.Is(err, store.ErrNotFound):
			a.unrecordPreview(principal, dec)
			httpx.Internal(w, r, a.Log, err)
			return false
		default:
			a.unrecordPreview(principal, dec)
		}
	}
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(dec.wait.Seconds())))))
	httpx.JSON(w, http.StatusTooManyRequests, map[string]any{
		"error": "Too many checks in a short time; try again in a moment", "code": "rate_limited"})
	return false
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	d, ok := a.decodeDraft(w, r, true, nil)
	if !ok {
		return
	}
	defer d.zero()
	sub, in, items, v := d.sub, d.in, d.items, d.v
	ctx := r.Context()

	mount, secretPath := items[0].Mount, items[0].Path
	lockedOn := func(id *uuid.UUID) {
		body := map[string]any{"error": reasonPathLocked, "code": "path_locked"}
		if id != nil {
			body["open_request_id"] = *id
		}
		httpx.JSON(w, http.StatusConflict, body)
	}
	// The same checks as preflight, before anything is sealed.
	now := a.now()
	pf, err := a.runChecks(ctx, sub, v, items, now)
	if errors.Is(err, errVaultUnreachable) {
		a.vaultUnreachable(w, v, err)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if rf := submitRefusal(pf, in.ProductionConfirmed, in.ReuseAcknowledged); rf != nil {
		httpx.JSON(w, rf.status, rf.body)
		return
	}

	// Applied values of this path stored before v0.8 (version 1) that equal
	// a new value get the new value's fingerprint: the same value on the
	// same key, so the same bound form. The approver's reuse check then
	// finds them (docs/security-review-v0.8.md, finding 1).
	stored, err := appliedFingerprints(ctx, a.DB, v.ID, mount, secretPath)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	type upgrade struct{ key, fp string }
	upgrades := map[uuid.UUID]upgrade{}

	crID := uuid.New()
	type sealedItem struct {
		id     uuid.UUID
		sealed secrets.Sealed
		fp     string
	}
	sealed := make([]sealedItem, len(items))
	for i := range items {
		sealed[i].id = uuid.New()
		if len(items[i].Value) == 0 {
			continue
		}
		s, err := a.Envelope.Seal(ctx, items[i].Value, []byte("change_items:"+sealed[i].id.String()))
		if err != nil {
			httpx.Internal(w, r, a.Log, fmt.Errorf("seal change item: %w", err))
			return
		}
		sealed[i].sealed = s
		sealed[i].fp = a.itemFingerprint(v.ID, items[i])
		for _, m := range stored.matches(a.HMAC, items[i].Key, sealed[i].fp, items[i].Value, uuid.Nil) {
			if m.version == 1 {
				upgrades[m.id] = upgrade{key: items[i].Key, fp: sealed[i].fp}
			}
		}
		secrets.Zero(items[i].Value)
	}
	confirmed := in.ProductionConfirmed && pf.Environment.TreatedAsProduction
	actor := sub.Principal.ID
	err = store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO change_requests (id, vault_id, maker_principal_id, justification, status, expires_at, created_at,
			mount, path, base_version, production_confirmed)
			VALUES ($1, $2, $3, $4, 'pending', $5, $6, $7, $8, $9, $10)`, crID, v.ID, actor, strings.TrimSpace(in.Justification), pf.ExpiresAt, now,
			mount, secretPath, items[0].BaseVersion, confirmed); err != nil {
			return err
		}
		// The statement repeats the scope the match was made in: only a
		// version-1 row of an applied request on this vault, mount, path
		// and key can take this fingerprint.
		for id, u := range upgrades {
			if _, err := tx.Exec(ctx, `UPDATE change_items SET hmac_fingerprint = $2, fingerprint_version = 2
				WHERE id = $1 AND fingerprint_version = 1 AND mount = $3 AND path = $4 AND key = $5
				  AND cr_id IN (SELECT id FROM change_requests WHERE vault_id = $6 AND status = 'applied')`,
				id, u.fp, mount, secretPath, u.key, v.ID); err != nil {
				return err
			}
		}
		ops := make([]map[string]any, len(items))
		for i, it := range items {
			var key *string
			if it.Op != OpDestroyHistory {
				k := it.Key
				key = &k
			}
			var ct, dek []byte
			if len(sealed[i].sealed.Ciphertext) > 0 {
				ct, dek = sealed[i].sealed.Ciphertext, sealed[i].sealed.WrappedDEK
			}
			versions := it.Versions
			if versions == nil {
				versions = []int{}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO change_items (id, cr_id, mount, path, key, op, base_version, versions,
				sealed_value, wrapped_dek, kek_version, hmac_fingerprint, fingerprint_version) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,2)`,
				sealed[i].id, crID, it.Mount, it.Path, key, string(it.Op), it.BaseVersion, versions,
				ct, dek, sealed[i].sealed.KEKVersion, sealed[i].fp); err != nil {
				return err
			}
			ops[i] = map[string]any{"op": it.Op, "ref": it.Mount + it.Path, "key": it.Key}
		}
		// The append-only records keep the production confirmation and the
		// environment it was given for (docs/security-review-v0.8.md,
		// finding 8).
		if err := addEvent(ctx, tx, crID, &actor, EventKind(StatusPending), map[string]any{"items": len(items),
			"production_confirmed": confirmed, "environment": pf.Environment.Label}); err != nil {
			return err
		}
		if err := httpx.Record(r, tx, "cr.opened", "change_request", crID.String(), &v.ClusterID,
			map[string]any{"vault_id": v.ID, "vault": v.Name, "items": ops,
				"production_confirmed": confirmed, "environment": pf.Environment.Label}); err != nil {
			return err
		}
		// Slack gets key names and operations, never values or fingerprints.
		fields := requestFields(v, pf.Environment, mount, secretPath)
		fields["Changes"] = changeLines(items)
		return notify.Emit(ctx, tx, notify.Event{Type: notify.CROpened, Key: notify.CROpened + ":" + crID.String(),
			Title: "Change request waiting for approval", Link: Link(crID), Fields: fields})
	})
	if isPathLocked(err) {
		// Lost the race against a concurrent create: the index is the lock.
		// Without the winner's id (lookup failed, or it already closed) the
		// client still gets path_locked and retries.
		id, lerr := openRequestOnPath(ctx, a.DB, v.ID, mount, secretPath)
		if lerr != nil {
			a.Log.Warn("path lock lost, open request lookup failed", "vault_id", v.ID, "error", lerr)
			id = nil
		}
		lockedOn(id)
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.Log.Info("change request opened", "cr_id", crID, "vault_id", v.ID, "items", len(items))
	cr, err := GetRequest(ctx, a.DB, sub, crID, a.now())
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, cr)
}

type decisionInput struct {
	Comment string `json:"comment"`
}

func (a *API) decodeDecision(w http.ResponseWriter, r *http.Request) (decisionInput, bool) {
	var in decisionInput
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid JSON body")
			return in, false
		}
	}
	in.Comment = strings.TrimSpace(in.Comment)
	if len(in.Comment) > MaxJustification {
		httpx.FieldErrors(w, "invalid comment", map[string]string{"comment": "too long"})
		return in, false
	}
	return in, true
}

// writeDeny maps rule errors to HTTP (403 role, 409 state).
func writeDeny(w http.ResponseWriter, err error) bool {
	var de *DenyError
	if !errors.As(err, &de) {
		return false
	}
	if de.Conflict {
		httpx.Error(w, http.StatusConflict, de.Reason)
	} else {
		httpx.Forbidden(w, de.Reason)
	}
	return true
}

// errHandled marks an error already written to the response.
var errHandled = errors.New("handled")

func (a *API) approve(w http.ResponseWriter, r *http.Request) { a.decide(w, r, EvApprove) }
func (a *API) reject(w http.ResponseWriter, r *http.Request)  { a.decide(w, r, EvReject) }

func (a *API) decide(w http.ResponseWriter, r *http.Request, ev Event) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	in, ok := a.decodeDecision(w, r)
	if !ok {
		return
	}
	if ev == EvReject && in.Comment == "" {
		httpx.FieldErrors(w, "a comment is required to reject", map[string]string{"comment": "required"})
		return
	}
	sub := httpx.Subject(r)
	ctx := r.Context()
	var wrote bool
	var vaultID uuid.UUID
	var pa *pendingApply
	expired := false
	// Read-only check first: only someone who may decide this request ever
	// waits for the vault lock (security review #3).
	vaultID, pastTTL, ok := a.precheckDecide(w, r, sub, id)
	if !ok {
		return
	}
	var moved *baseMoved
	tx1 := func(fn func(tx pgx.Tx) error) error { return store.Tx(ctx, a.DB, fn) }
	var sess *vaultSession
	if ev == EvApprove {
		// The vault lock is held from transaction 1 until the outcome is
		// recorded, so drift never sees a half-recorded write. Both
		// transactions run on the locked connection.
		var err error
		sess, err = lockVaultSession(ctx, a.DB, vaultID)
		if errors.Is(err, errVaultBusy) {
			httpx.Error(w, http.StatusConflict, err.Error())
			return
		}
		if err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		defer sess.Unlock()
		tx1 = func(fn func(tx pgx.Tx) error) error { return sess.Tx(ctx, fn) }
		if !pastTTL {
			// The base version again, under the vault lock (no Olympos
			// write can land in between) and outside any transaction.
			moved, err = a.approveBaseCheck(ctx, sess.conn, id, vaultID)
			if errors.Is(err, errVaultUnreachable) {
				a.vaultUnreachable(w, VaultInfo{ID: vaultID}, err)
				return
			}
			if err != nil {
				httpx.Internal(w, r, a.Log, err)
				return
			}
		}
	}
	err := tx1(func(tx pgx.Tx) error {
		c, err := lockCR(ctx, tx, id)
		if errors.Is(err, errNotFound) {
			httpx.NotFound(w)
			return errHandled
		}
		if err != nil {
			return err
		}
		if c.VaultID != vaultID {
			// A request never moves between vaults; refuse rather than
			// write under the wrong lock (security review #7).
			return fmt.Errorf("change request %s: vault changed under the lock", c.ID)
		}
		v, err := LoadVault(ctx, tx, c.VaultID)
		if errors.Is(err, store.ErrNotFound) || err == nil && !sub.Can(authz.PermRead, v.Labels) {
			httpx.NotFound(w)
			return errHandled
		}
		if err != nil {
			return err
		}
		maker, err := authz.GetPrincipal(ctx, tx, c.MakerID)
		if err != nil {
			return err
		}
		now := a.now()
		if err := CheckDecide(sub, maker, v.Labels, c.Status, c.ExpiresAt, now); err != nil {
			var de *DenyError
			if errors.As(err, &de) && de.Reason == ReasonExpired && c.Status == StatusPending {
				// Expire it now (and commit) rather than leave it to the job.
				if err := a.expireOne(ctx, tx, c, v); err != nil {
					return err
				}
				expired = true
				return nil
			}
			writeDeny(w, err)
			return errHandled
		}
		actor := sub.Principal.ID
		if ev == EvReject {
			return a.rejectTx(ctx, r, tx, c, v, actor, in.Comment)
		}
		if moved != nil {
			return a.conflictTx(ctx, r, tx, c, v, actor, in.Comment, *moved)
		}
		pa, err = a.approveTx(ctx, r, tx, c, v, actor, in.Comment)
		if pa != nil {
			pa.sess = sess
		}
		return err
	})
	if errors.Is(err, errHandled) {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if expired {
		httpx.Error(w, http.StatusConflict, ReasonExpired)
		return
	}
	if pa != nil {
		wrote = a.apply(ctx, pa)
	}
	if wrote && a.OnApplied != nil {
		a.OnApplied(vaultID)
	}
	cr, err := GetRequest(ctx, a.DB, sub, id, a.now())
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, cr)
}

// precheckDecide authorizes a decision without locks: unknown or invisible
// requests are 404, a decision the caller may not take is refused, and any
// read error is a 500 (never "carry on without the lock"). Expired pending
// requests pass (pastTTL), so the locked path expires them.
func (a *API) precheckDecide(w http.ResponseWriter, r *http.Request, sub *authz.Subject, id uuid.UUID) (vaultID uuid.UUID, pastTTL, ok bool) {
	ctx := r.Context()
	var makerID uuid.UUID
	var st string
	var expiresAt time.Time
	err := a.DB.QueryRow(ctx, `SELECT vault_id, maker_principal_id, status, expires_at FROM change_requests WHERE id = $1`, id).
		Scan(&vaultID, &makerID, &st, &expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.NotFound(w)
		return uuid.Nil, false, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return uuid.Nil, false, false
	}
	v, err := LoadVault(ctx, a.DB, vaultID)
	if errors.Is(err, store.ErrNotFound) || err == nil && !sub.Can(authz.PermRead, v.Labels) {
		httpx.NotFound(w)
		return uuid.Nil, false, false
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return uuid.Nil, false, false
	}
	maker, err := authz.GetPrincipal(ctx, a.DB, makerID)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return uuid.Nil, false, false
	}
	if err := CheckDecide(sub, maker, v.Labels, Status(st), expiresAt, a.now()); err != nil {
		var de *DenyError
		if !(errors.As(err, &de) && de.Reason == ReasonExpired && Status(st) == StatusPending) {
			writeDeny(w, err)
			return uuid.Nil, false, false
		}
		pastTTL = true
	}
	return vaultID, pastTTL, true
}

func (a *API) rejectTx(ctx context.Context, r *http.Request, tx pgx.Tx, c lockedCR, v VaultInfo, actor uuid.UUID, comment string) error {
	to, err := Next(c.Status, EvReject)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = $2, checker_principal_id = $3, decided_at = $4, decision_comment = $5
		WHERE id = $1`, c.ID, string(to), actor, a.now(), comment); err != nil {
		return err
	}
	if err := scrub(ctx, tx, c.ID); err != nil {
		return err
	}
	if err := addEvent(ctx, tx, c.ID, &actor, EventKind(to), map[string]any{"comment": comment}); err != nil {
		return err
	}
	if err := httpx.Record(r, tx, "cr.rejected", "change_request", c.ID.String(), &v.ClusterID, map[string]any{"vault_id": v.ID}); err != nil {
		return err
	}
	return notify.Emit(ctx, tx, notify.Event{Type: notify.CRRejected, Key: notify.CRRejected + ":" + c.ID.String(),
		Title: "Change request rejected", Link: Link(c.ID), Fields: map[string]string{"Vault": v.Name}})
}

// baseMoved: on approve, the secret is no longer at the request's base.
type baseMoved struct {
	base, current int
}

func (m baseMoved) message() string {
	if m.current == 0 {
		return "The secret no longer exists since this request was opened; nothing was written"
	}
	return fmt.Sprintf("The secret changed to v%d since this request was opened; nothing was written", m.current)
}

// approveBaseCheck reads the request's path and base version and compares
// them with the current version in Vault. It returns nil when nothing
// moved, and skips the check for legacy requests without a path (Vault's
// cas still guards them), for destroy_history (no new version is written)
// and for requests no longer pending (the locked path refuses them). It
// returns errVaultUnreachable when the metadata cannot be read.
func (a *API) approveBaseCheck(ctx context.Context, q store.Querier, crID, vaultID uuid.UUID) (*baseMoved, error) {
	var mount, secretPath *string
	var base *int
	var st string
	var destroy bool
	err := q.QueryRow(ctx, `SELECT cr.mount, cr.path, cr.base_version, cr.status,
			EXISTS (SELECT 1 FROM change_items ci WHERE ci.cr_id = cr.id AND ci.op = 'destroy_history')
		FROM change_requests cr WHERE cr.id = $1 AND cr.vault_id = $2`, crID, vaultID).Scan(&mount, &secretPath, &base, &st, &destroy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // gone or moved: the locked path answers
	}
	if err != nil {
		return nil, err
	}
	if mount == nil || secretPath == nil || base == nil || destroy || Status(st) != StatusPending {
		return nil, nil
	}
	current, err := a.currentVersion(ctx, vaultID, *mount, *secretPath)
	if err != nil {
		return nil, err
	}
	if current == *base {
		return nil, nil
	}
	return &baseMoved{base: *base, current: current}, nil
}

// conflictTx closes a request whose base moved before approval: it records
// the approval and goes approved → applying → failed (conflict) in one
// transaction, without calling Vault. The values are scrubbed.
func (a *API) conflictTx(ctx context.Context, r *http.Request, tx pgx.Tx, c lockedCR, v VaultInfo, actor uuid.UUID, comment string, m baseMoved) error {
	approved, err := Next(c.Status, EvApprove)
	if err != nil {
		return err
	}
	applying, err := Next(approved, EvApplyStart)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = $2, checker_principal_id = $3, decided_at = $4, decision_comment = $5,
		applying_at = now() WHERE id = $1`, c.ID, string(applying), actor, a.now(), comment); err != nil {
		return err
	}
	if err := addEvent(ctx, tx, c.ID, &actor, EventKind(approved), map[string]any{"comment": comment}); err != nil {
		return err
	}
	if err := httpx.Record(r, tx, "cr.approved", "change_request", c.ID.String(), &v.ClusterID, map[string]any{"vault_id": v.ID}); err != nil {
		return err
	}
	// No writes are sent: the plan is never unsealed.
	if err := addEvent(ctx, tx, c.ID, nil, EventKind(applying), map[string]any{"writes": 0}); err != nil {
		return err
	}
	msg := m.message()
	a.Log.Warn("change request base moved before approval; nothing written", "cr_id", c.ID, "vault_id", v.ID,
		"base_version", m.base, "current_version", m.current)
	return a.recordFailure(ctx, tx, c.ID, v, msg, FailConflict, map[string]any{
		"applied": []map[string]any{}, "base_version": m.base, "current_version": m.current})
}

// recordFailure moves an 'applying' request to 'failed' with msg and code:
// it scrubs the values, adds the failed event, records cr.failed and emits
// it. details go to both the event and the activity entry (failure and code
// are added).
func (a *API) recordFailure(ctx context.Context, tx pgx.Tx, crID uuid.UUID, v VaultInfo, msg, code string, details map[string]any) error {
	to, err := Next(StatusApplying, EvApplyErr)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = $2, failure = $3, failure_code = $4 WHERE id = $1`,
		crID, string(to), msg, code); err != nil {
		return err
	}
	if err := scrub(ctx, tx, crID); err != nil {
		return err
	}
	ev := map[string]any{"failure": msg, "code": code}
	act := map[string]any{"vault_id": v.ID, "failure": msg, "code": code}
	for k, x := range details {
		ev[k], act[k] = x, x
	}
	if err := addEvent(ctx, tx, crID, nil, EventKind(to), ev); err != nil {
		return err
	}
	if err := activity.Record(ctx, tx, activity.Entry{Action: "cr.failed", ObjectType: "change_request", ObjectID: crID.String(),
		ClusterID: &v.ClusterID, Details: act}); err != nil {
		return err
	}
	return notify.Emit(ctx, tx, notify.Event{Type: notify.CRFailed, Key: notify.CRFailed + ":" + crID.String(),
		Title: "Change request failed to apply", Link: Link(crID), Fields: map[string]string{"Vault": v.Name}})
}

// pendingApply is an approved request committed as 'applying', with its
// unsealed plan in memory (zeroed after the Vault call).
type pendingApply struct {
	crID  uuid.UUID
	v     VaultInfo
	items []Item
	plan  []Write
	sess  *vaultSession // transaction 2 runs on the locked connection
}

// approveTx is transaction 1: it records the approval and moves the request
// to 'applying', and unseals the plan. Vault is called only after commit.
func (a *API) approveTx(ctx context.Context, r *http.Request, tx pgx.Tx, c lockedCR, v VaultInfo, actor uuid.UUID, comment string) (*pendingApply, error) {
	to, err := Next(c.Status, EvApprove)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = $2, checker_principal_id = $3, decided_at = $4, decision_comment = $5
		WHERE id = $1`, c.ID, string(to), actor, a.now(), comment); err != nil {
		return nil, err
	}
	if err := addEvent(ctx, tx, c.ID, &actor, EventKind(to), map[string]any{"comment": comment}); err != nil {
		return nil, err
	}
	if err := httpx.Record(r, tx, "cr.approved", "change_request", c.ID.String(), &v.ClusterID, map[string]any{"vault_id": v.ID}); err != nil {
		return nil, err
	}
	if err := notify.Emit(ctx, tx, notify.Event{Type: notify.CRApproved, Key: notify.CRApproved + ":" + c.ID.String(),
		Title: "Change request approved", Link: Link(c.ID), Fields: map[string]string{"Vault": v.Name}}); err != nil {
		return nil, err
	}
	items, err := a.unsealItems(ctx, tx, c.ID)
	if err != nil {
		zeroItems(items)
		return nil, err
	}
	plan, err := Plan(items)
	if err != nil {
		zeroItems(items)
		return nil, err
	}
	if to, err = Next(to, EvApplyStart); err != nil {
		zeroItems(items)
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = $2, applying_at = now() WHERE id = $1`, c.ID, string(to)); err != nil {
		zeroItems(items)
		return nil, err
	}
	if err := addEvent(ctx, tx, c.ID, nil, EventKind(to), map[string]any{"writes": len(plan)}); err != nil {
		zeroItems(items)
		return nil, err
	}
	return &pendingApply{crID: c.ID, v: v, items: items, plan: plan}, nil
}

// apply calls Vault (cas) and runs transaction 2. A failure to record the
// outcome leaves the request in 'applying' for ReconcileApplying. It reports
// whether Vault was written.
func (a *API) apply(ctx context.Context, p *pendingApply) bool {
	defer zeroItems(p.items)
	ctx = context.WithoutCancel(ctx) // a closed browser tab must not abort a write half-way
	if a.Faults != nil && a.Faults.BeforeVault != nil {
		if err := a.Faults.BeforeVault(); err != nil {
			a.Log.Error("change request apply interrupted before the vault call", "cr_id", p.crID, "err", err)
			return false
		}
	}
	actx, cancel := context.WithTimeout(ctx, applyTimeout)
	applied, applyErr := a.Applier.Apply(actx, p.v.ID, p.plan)
	cancel()
	zeroItems(p.items)
	if a.Faults != nil && a.Faults.AfterVault != nil {
		if err := a.Faults.AfterVault(); err != nil {
			a.Log.Error("change request outcome not recorded; the reconciler will settle it", "cr_id", p.crID, "err", err)
			return len(applied) > 0
		}
	}
	if OutcomeUnknown(applyErr) {
		// Leave it 'applying': the values stay sealed until the reconciler
		// reads the vault and records what happened.
		a.Log.Warn("change request outcome unknown; the reconciler will settle it", "cr_id", p.crID, "err", applyErr)
		return len(applied) > 0
	}
	code := ""
	switch {
	case IsConflict(applyErr):
		code = FailConflict
	case applyErr != nil:
		code = FailApplyError
	}
	fctx, fcancel := context.WithTimeout(ctx, 30*time.Second)
	defer fcancel()
	finish := func(tx pgx.Tx) error {
		return a.finishApply(fctx, tx, p.crID, p.v, applied, applyErr, code, len(p.plan), false)
	}
	var err error
	if p.sess != nil {
		err = p.sess.Tx(fctx, finish)
	} else {
		err = store.Tx(fctx, a.DB, finish)
	}
	if err != nil {
		a.Log.Error("change request outcome not recorded; the reconciler will settle it", "cr_id", p.crID, "err", err)
	}
	return len(applied) > 0
}

// finishApply is transaction 2 (and the reconciler's): it records the
// versions Olympos produced and moves 'applying' to 'applied' or 'failed'.
// A request no longer in 'applying' was settled already: nothing happens.
func (a *API) finishApply(ctx context.Context, tx pgx.Tx, crID uuid.UUID, v VaultInfo, applied []Applied, applyErr error,
	code string, planLen int, reconciled bool) error {
	c, err := lockCR(ctx, tx, crID)
	if err != nil {
		return err
	}
	if c.Status != StatusApplying {
		return nil
	}
	produced := []map[string]any{}
	for _, ap := range applied {
		if ap.Kind != WriteDestroy && ap.Version > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO vault_managed_versions (vault_id, mount, path, version, cr_id) VALUES ($1,$2,$3,$4,$5)
				ON CONFLICT DO NOTHING`, v.ID, ap.Mount, ap.Path, ap.Version, crID); err != nil {
				return err
			}
		}
		produced = append(produced, map[string]any{"ref": ap.Mount + ap.Path, "kind": ap.Kind, "version": ap.Version})
	}
	if applyErr != nil {
		msg := SafeMessage(applyErr)
		if len(applied) > 0 {
			msg = fmt.Sprintf("%s (%d of %d writes were applied before the failure)", msg, len(applied), planLen)
		}
		a.Log.Warn("change request apply failed", "cr_id", crID, "vault_id", v.ID, "failure", msg, "code", code, "reconciled", reconciled)
		details := map[string]any{"applied": produced}
		if reconciled {
			details["reconciled"] = true
		}
		return a.recordFailure(ctx, tx, crID, v, msg, code, details)
	}
	to, err := Next(StatusApplying, EvApplyOK)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = $2, applied_at = $3 WHERE id = $1`, crID, string(to), a.now()); err != nil {
		return err
	}
	if err := scrub(ctx, tx, crID); err != nil {
		return err
	}
	details := map[string]any{"applied": produced}
	action := "cr.applied"
	if reconciled {
		details["reconciled"] = true
		action = "cr.applied_reconciled"
	}
	if err := addEvent(ctx, tx, crID, nil, EventKind(to), details); err != nil {
		return err
	}
	if err := activity.Record(ctx, tx, activity.Entry{Action: action, ObjectType: "change_request", ObjectID: crID.String(),
		ClusterID: &v.ClusterID, Details: map[string]any{"vault_id": v.ID, "applied": produced}}); err != nil {
		return err
	}
	a.Log.Info("change request applied", "cr_id", crID, "vault_id", v.ID, "writes", planLen, "reconciled", reconciled)
	return nil
}

func (a *API) unsealItems(ctx context.Context, tx pgx.Tx, crID uuid.UUID) ([]Item, error) {
	rows, err := tx.Query(ctx, `SELECT id, mount, path, COALESCE(key, ''), op, base_version, versions, sealed_value, wrapped_dek, kek_version
		FROM change_items WHERE cr_id = $1 ORDER BY created_at, id`, crID)
	if err != nil {
		return nil, err
	}
	type row struct {
		id uuid.UUID
		it Item
		s  secrets.Sealed
	}
	var rs []row
	for rows.Next() {
		var x row
		var op string
		if err := rows.Scan(&x.id, &x.it.Mount, &x.it.Path, &x.it.Key, &op, &x.it.BaseVersion, &x.it.Versions,
			&x.s.Ciphertext, &x.s.WrappedDEK, &x.s.KEKVersion); err != nil {
			rows.Close()
			return nil, err
		}
		x.it.Op = Op(op)
		rs = append(rs, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(rs))
	for _, x := range rs {
		if x.it.Op == OpCreate || x.it.Op == OpReplace {
			val, err := a.Envelope.Open(ctx, x.s, []byte("change_items:"+x.id.String()))
			if err != nil {
				zeroItems(items)
				return nil, fmt.Errorf("unseal change item %s: %w", x.id, err)
			}
			x.it.Value = val
		}
		items = append(items, x.it)
	}
	return items, nil
}

func (a *API) cancel(w http.ResponseWriter, r *http.Request) {
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	sub := httpx.Subject(r)
	ctx := r.Context()
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		c, err := lockCR(ctx, tx, id)
		if errors.Is(err, errNotFound) {
			httpx.NotFound(w)
			return errHandled
		}
		if err != nil {
			return err
		}
		v, err := LoadVault(ctx, tx, c.VaultID)
		if errors.Is(err, store.ErrNotFound) || err == nil && !sub.Can(authz.PermRead, v.Labels) {
			httpx.NotFound(w)
			return errHandled
		}
		if err != nil {
			return err
		}
		maker, err := authz.GetPrincipal(ctx, tx, c.MakerID)
		if err != nil {
			return err
		}
		if err := CheckCancel(sub, maker, c.Status); err != nil {
			writeDeny(w, err)
			return errHandled
		}
		to, err := Next(c.Status, EvCancel)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = $2, decided_at = $3 WHERE id = $1`, c.ID, string(to), a.now()); err != nil {
			return err
		}
		if err := scrub(ctx, tx, c.ID); err != nil {
			return err
		}
		actor := sub.Principal.ID
		if err := addEvent(ctx, tx, c.ID, &actor, EventKind(to), nil); err != nil {
			return err
		}
		return httpx.Record(r, tx, "cr.cancelled", "change_request", c.ID.String(), &v.ClusterID, map[string]any{"vault_id": v.ID})
	})
	if errors.Is(err, errHandled) {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	cr, err := GetRequest(ctx, a.DB, sub, id, a.now())
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, cr)
}

// ---------------------------------------------------------------- expiry

func (a *API) expireOne(ctx context.Context, tx pgx.Tx, c lockedCR, v VaultInfo) error {
	to, err := Next(c.Status, EvExpire)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET status = $2, decided_at = $3 WHERE id = $1`, c.ID, string(to), a.now()); err != nil {
		return err
	}
	if err := scrub(ctx, tx, c.ID); err != nil {
		return err
	}
	if err := addEvent(ctx, tx, c.ID, nil, EventKind(to), nil); err != nil {
		return err
	}
	if err := activity.Record(ctx, tx, activity.Entry{Action: "cr.expired", ObjectType: "change_request", ObjectID: c.ID.String(),
		ClusterID: clusterRef(v), Details: map[string]any{"vault_id": v.ID}}); err != nil {
		return err
	}
	return notify.Emit(ctx, tx, notify.Event{Type: notify.CRExpired, Key: notify.CRExpired + ":" + c.ID.String(),
		Title: "Change request expired", Link: Link(c.ID), Fields: map[string]string{"Vault": v.Name}})
}

// ExpireDue moves pending requests past their TTL to expired (job, every
// minute on the leader). Returns how many expired.
func (a *API) ExpireDue(ctx context.Context) (int, error) {
	n := 0
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM change_requests WHERE status = 'pending' AND expires_at <= $1
			ORDER BY expires_at LIMIT 200 FOR UPDATE SKIP LOCKED`, a.now())
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			c, err := lockCR(ctx, tx, id)
			if err != nil {
				return err
			}
			v, err := LoadVault(ctx, tx, c.VaultID)
			if errors.Is(err, store.ErrNotFound) {
				// Cluster revoked: still expire, without vault details.
				v = VaultInfo{ID: c.VaultID}
			} else if err != nil {
				return err
			}
			if err := a.expireOne(ctx, tx, c, v); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if n > 0 {
		a.Log.Info("change requests expired", "count", n)
	}
	return n, err
}

// requestFields are the fields shared by cr.opened and cr.expiring: where the
// change lands, never what it contains.
func requestFields(v VaultInfo, env environment.Environment, mount, path string) map[string]string {
	f := map[string]string{"Vault": v.Name, "Cluster": v.ClusterName, "Environment": env.Label}
	if path != "" {
		f["Secret"] = mount + path
	}
	for k, val := range f {
		if val == "" {
			delete(f, k)
		}
	}
	return f
}

// changeLines is one line per item: ~ key (replace), + key (create),
// U+2212 key (delete), destroy versions 1, 2. Key names and operations only.
func changeLines(items []Item) string {
	lines := make([]string, 0, len(items))
	for _, it := range items {
		switch it.Op {
		case OpReplace:
			lines = append(lines, "~ "+it.Key)
		case OpCreate:
			lines = append(lines, "+ "+it.Key)
		case OpDelete:
			lines = append(lines, "\u2212 "+it.Key)
		case OpDestroyHistory:
			vs := make([]string, len(it.Versions))
			for i, n := range it.Versions {
				vs[i] = strconv.Itoa(n)
			}
			lines = append(lines, "destroy versions "+strings.Join(vs, ", "))
		}
	}
	return strings.Join(lines, "\n")
}

// expiringLead is how long before expires_at cr.expiring fires.
const expiringLead = 12 * time.Hour

// expiringTitle is cr.expiring's title: the hours left, rounded up, at
// least 1.
func expiringTitle(left time.Duration) string {
	h := int(math.Ceil(left.Hours()))
	if h <= 1 {
		return "Change request expires in 1 hour"
	}
	return fmt.Sprintf("Change request expires in %d hours", h)
}

// NotifyExpiring emits cr.expiring once for each pending request that expires
// within 12 hours and has not expired yet (job, every minute on the leader); a request whose vault's
// cluster was revoked is marked without an event. Returns how many it
// emitted.
func (a *API) NotifyExpiring(ctx context.Context) (int, error) {
	n := 0
	err := store.Tx(ctx, a.DB, func(tx pgx.Tx) error {
		type due struct {
			id      uuid.UUID
			vaultID uuid.UUID
			mount   string
			path    string
			expires time.Time
		}
		rows, err := tx.Query(ctx, `SELECT id, vault_id, COALESCE(mount, ''), COALESCE(path, ''), expires_at FROM change_requests
			WHERE status = 'pending' AND expiring_notified_at IS NULL AND expires_at > $1 AND expires_at - make_interval(secs => $2) <= $1
			ORDER BY expires_at LIMIT 200 FOR UPDATE SKIP LOCKED`, a.now(), expiringLead.Seconds())
		if err != nil {
			return err
		}
		var list []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.id, &d.vaultID, &d.mount, &d.path, &d.expires); err != nil {
				rows.Close()
				return err
			}
			list = append(list, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		now := a.now()
		for _, d := range list {
			v, err := LoadVault(ctx, tx, d.vaultID)
			// The vault's cluster was revoked: there is no vault to name and
			// nobody can act on the request.
			revoked := errors.Is(err, store.ErrNotFound)
			if err != nil && !revoked {
				return err
			}
			// Marked either way, so a request is picked up once.
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET expiring_notified_at = $2 WHERE id = $1`, d.id, now); err != nil {
				return err
			}
			if revoked {
				continue
			}
			if err := notify.Emit(ctx, tx, notify.Event{Type: notify.CRExpiring, Key: notify.CRExpiring + ":" + d.id.String(),
				Title: expiringTitle(d.expires.Sub(now)), Link: Link(d.id),
				Fields: requestFields(v, environment.Classify(v.Labels), d.mount, d.path)}); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if n > 0 {
		a.Log.Info("change requests expiring", "count", n)
	}
	return n, err
}

func clusterRef(v VaultInfo) *uuid.UUID {
	if v.ClusterID == uuid.Nil {
		return nil
	}
	id := v.ClusterID
	return &id
}
