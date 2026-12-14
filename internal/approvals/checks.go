package approvals

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/environment"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The checks run before sending (POST /change-requests/preflight) and again
// on submit (docs/design/vaults-v2.md, "Checks").
const (
	CheckBaseVersion       = "base_version"
	CheckOpenRequest       = "open_request"
	CheckEligibleApprovers = "eligible_approvers"
	CheckReuse             = "reuse"
	CheckExpiry            = "expiry"
)

// Check is one server-side check of a draft.
type Check struct {
	ID       string `json:"id"` // base_version | open_request | eligible_approvers | reuse | expiry
	OK       bool   `json:"ok"`
	Blocking bool   `json:"blocking"` // reuse is not blocking (acknowledgeable)
	Message  string `json:"message"`

	CurrentVersion int        `json:"current_version,omitempty"`
	ChangedBy      string     `json:"changed_by,omitempty"` // "maker → approver" or "outside Olympos"
	OpenRequestID  *uuid.UUID `json:"open_request_id,omitempty"`
}

// PreflightItem is one item of the draft as the checks saw it: never its
// value, only the fingerprint of a new value.
type PreflightItem struct {
	Key         string `json:"key"`
	Op          Op     `json:"op"`
	Fingerprint string `json:"fingerprint"` // "" for delete
	Reused      bool   `json:"reused"`
}

// Preflight is the result of the checks.
type Preflight struct {
	OK                bool                    `json:"ok"` // every blocking check passed
	Environment       environment.Environment `json:"environment"`
	ExpiresAt         time.Time               `json:"expires_at"`
	Checks            []Check                 `json:"checks"`
	Items             []PreflightItem         `json:"items"`
	EligibleApprovers []Approver              `json:"eligible_approvers"`
}

// errVaultUnreachable: the KV metadata could not be read, so the base
// version cannot be checked. Preflight and submit answer 503.
var errVaultUnreachable = errors.New("the vault cannot be reached")

// inspectTimeout bounds the metadata read of one check run.
const inspectTimeout = 15 * time.Second

// changedOutside is ChangedBy for a version Olympos did not write.
const changedOutside = "outside Olympos"

func baseCheck(base, current int, changedBy string) Check {
	c := Check{ID: CheckBaseVersion, Blocking: true, CurrentVersion: current}
	if current == base {
		c.OK = true
		c.Message = fmt.Sprintf("Secret is still at v%d", current)
		return c
	}
	if current == 0 {
		// The path is gone (deleted with its metadata) since the draft's base.
		c.Message = "The secret no longer exists; review your draft again"
		return c
	}
	c.ChangedBy = changedBy
	c.Message = fmt.Sprintf("Changed to v%d by %s, review your draft again", current, changedBy)
	return c
}

// destroyBaseCheck: destroying old versions writes no new version, so it
// does not depend on the current one.
func destroyBaseCheck() Check {
	return Check{ID: CheckBaseVersion, OK: true, Blocking: true, Message: "Destroying old versions does not depend on the current version"}
}

func openCheck(id *uuid.UUID) Check {
	c := Check{ID: CheckOpenRequest, Blocking: true}
	if id == nil {
		c.OK = true
		c.Message = "No other open request on this secret"
		return c
	}
	c.OpenRequestID = id
	c.Message = fmt.Sprintf("CR-%s is open on this secret", id.String()[:8])
	return c
}

func approversCheck(n int) Check {
	c := Check{ID: CheckEligibleApprovers, Blocking: true, OK: n > 0}
	switch n {
	case 0:
		c.Message = "Nobody else can approve this request. An admin can grant vault-approver on this vault's cluster."
	case 1:
		c.Message = "1 person can approve"
	default:
		c.Message = fmt.Sprintf("%d people can approve", n)
	}
	return c
}

func reuseCheck(keys []string) Check {
	c := Check{ID: CheckReuse}
	if len(keys) == 0 {
		c.OK = true
		c.Message = "Not values you wrote before"
		return c
	}
	c.Message = fmt.Sprintf("The new value of %s is a value you wrote here before", strings.Join(keys, ", "))
	return c
}

func expiryCheck(at time.Time) Check {
	return Check{ID: CheckExpiry, OK: true, Message: fmt.Sprintf("Expires at %s if nobody decides", at.UTC().Format("2006-01-02 15:04 UTC"))}
}

func blockingOK(checks []Check) bool {
	for _, c := range checks {
		if c.Blocking && !c.OK {
			return false
		}
	}
	return true
}

// failed lists the ids of the checks that did not pass.
func (p *Preflight) failed() []string {
	out := []string{}
	for _, c := range p.Checks {
		if !c.OK {
			out = append(out, c.ID)
		}
	}
	return out
}

func (p *Preflight) check(id string) Check {
	for _, c := range p.Checks {
		if c.ID == id {
			return c
		}
	}
	return Check{ID: id}
}

// refusal is a coded error answer to a submit.
type refusal struct {
	status int
	code   string
	body   map[string]any
}

func refuse(status int, code, msg string) *refusal {
	return &refusal{status: status, code: code, body: map[string]any{"error": msg, "code": code}}
}

// submitRefusal maps a failed check run to the answer of POST
// /change-requests, in this order: open request (409), base moved (409),
// approvers (422), production confirmation (422), reuse (422). nil when the
// request may be stored.
func submitRefusal(p *Preflight, productionConfirmed, reuseAcknowledged bool) *refusal {
	if c := p.check(CheckOpenRequest); !c.OK {
		r := refuse(http.StatusConflict, "path_locked", reasonPathLocked)
		if c.OpenRequestID != nil {
			r.body["open_request_id"] = *c.OpenRequestID
		}
		return r
	}
	if c := p.check(CheckBaseVersion); !c.OK {
		r := refuse(http.StatusConflict, "base_version_moved", c.Message)
		r.body["current_version"] = c.CurrentVersion
		if c.ChangedBy != "" {
			r.body["changed_by"] = c.ChangedBy
		}
		return r
	}
	if c := p.check(CheckEligibleApprovers); !c.OK {
		return refuse(http.StatusUnprocessableEntity, "no_eligible_approvers", c.Message)
	}
	if p.Environment.TreatedAsProduction && !productionConfirmed {
		return refuse(http.StatusUnprocessableEntity, "production_confirmation_required",
			"Confirm that you are changing a production secret")
	}
	if c := p.check(CheckReuse); !c.OK && !reuseAcknowledged {
		r := refuse(http.StatusUnprocessableEntity, "reuse_not_acknowledged", c.Message)
		keys := []string{}
		for _, it := range p.Items {
			if it.Reused {
				keys = append(keys, it.Key)
			}
		}
		r.body["keys"] = keys
		return r
	}
	return nil
}

// runChecks runs the checks of a validated draft (one path, see
// ValidateItems) for sub. It reads values only to fingerprint them and never
// zeroes them: the caller owns the plaintext. It returns errVaultUnreachable
// when the KV metadata cannot be read.
func (a *API) runChecks(ctx context.Context, sub *authz.Subject, v VaultInfo, items []Item, now time.Time) (*Preflight, error) {
	mount, secretPath, base := items[0].Mount, items[0].Path, items[0].BaseVersion
	expiresAt := now.Add(a.ttl())
	p := &Preflight{Environment: environment.Classify(v.Labels), ExpiresAt: expiresAt}

	// Base version first: an unreachable vault stops the run before any
	// value is fingerprinted.
	var base1 Check
	if items[0].Op == OpDestroyHistory {
		base1 = destroyBaseCheck()
	} else {
		current, err := a.currentVersion(ctx, v.ID, mount, secretPath)
		if err != nil {
			return nil, err
		}
		changedBy := ""
		if current != base && current > 0 {
			if changedBy, err = changedByOf(ctx, a.DB, v.ID, mount, secretPath, current); err != nil {
				return nil, err
			}
		}
		base1 = baseCheck(base, current, changedBy)
	}

	openID, err := openRequestOnPath(ctx, a.DB, v.ID, mount, secretPath)
	if err != nil {
		return nil, err
	}
	approvers, err := EligibleApprovers(ctx, a.DB, sub.Principal, v.Labels, sub.ActiveIssuer, expiresAt, now)
	if err != nil {
		return nil, err
	}
	p.EligibleApprovers = approvers

	stored, err := appliedFingerprints(ctx, a.DB, v.ID, mount, secretPath)
	if err != nil {
		return nil, err
	}
	var reused []string
	p.Items = make([]PreflightItem, len(items))
	for i, it := range items {
		pi := PreflightItem{Key: it.Key, Op: it.Op}
		if (it.Op == OpCreate || it.Op == OpReplace) && len(it.Value) > 0 {
			pi.Fingerprint = a.itemFingerprint(v.ID, it)
			// The maker side: only the maker's own values.
			if len(stored.matches(a.HMAC, it.Key, pi.Fingerprint, it.Value, sub.Principal.ID)) > 0 {
				pi.Reused = true
				reused = append(reused, it.Key)
			}
		}
		p.Items[i] = pi
	}

	p.Checks = []Check{base1, openCheck(openID), approversCheck(len(approvers)), reuseCheck(reused), expiryCheck(expiresAt)}
	p.OK = blockingOK(p.Checks)
	return p, nil
}

// currentVersion reads the current version of a secret; 0 when the path
// does not exist.
func (a *API) currentVersion(ctx context.Context, vaultID uuid.UUID, mount, secretPath string) (int, error) {
	if a.Inspector == nil {
		return 0, fmt.Errorf("%w: no inspector configured", errVaultUnreachable)
	}
	ictx, cancel := context.WithTimeout(ctx, inspectTimeout)
	defer cancel()
	meta, err := a.Inspector.KVMetadata(ictx, vaultID, mount, secretPath)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", errVaultUnreachable, err)
	}
	if meta == nil {
		return 0, nil
	}
	return meta.Current, nil
}

// changedByOf names who wrote a version: "maker → approver" when Olympos
// wrote it, otherwise "outside Olympos".
func changedByOf(ctx context.Context, q store.Querier, vaultID uuid.UUID, mount, secretPath string, version int) (string, error) {
	var maker, checker string
	// Named as principalName does: display name, else UPN, else subject.
	err := q.QueryRow(ctx, `SELECT COALESCE(NULLIF(m.display_name_snapshot, ''), NULLIF(m.upn_snapshot, ''), m.subject, ''),
			COALESCE(NULLIF(c.display_name_snapshot, ''), NULLIF(c.upn_snapshot, ''), c.subject, '')
		FROM vault_managed_versions mv
		JOIN change_requests cr ON cr.id = mv.cr_id
		JOIN principals m ON m.id = cr.maker_principal_id
		LEFT JOIN principals c ON c.id = cr.checker_principal_id
		WHERE mv.vault_id = $1 AND mv.mount = $2 AND mv.path = $3 AND mv.version = $4`,
		vaultID, mount, secretPath, version).Scan(&maker, &checker)
	if errors.Is(err, pgx.ErrNoRows) {
		return changedOutside, nil
	}
	if err != nil {
		return "", err
	}
	if checker == "" {
		return maker, nil
	}
	return maker + " → " + checker, nil
}

// itemFingerprint is the fingerprint Olympos stores and shows for the new
// value of a validated item: bound to the vault, mount, path and key
// (fingerprint_version 2, docs/security-review-v0.8.md, finding 1).
func (a *API) itemFingerprint(vaultID uuid.UUID, it Item) string {
	return a.HMAC.ChangeItemFingerprint(vaultID.String(), it.Mount, it.Path, it.Key, it.Value)
}

// storedFingerprint is the fingerprint of a value Olympos applied.
type storedFingerprint struct {
	id      uuid.UUID
	fp      string
	version int // 1: Fingerprint(value), before v0.8; 2: itemFingerprint
	maker   uuid.UUID
}

// appliedValues holds, per key, the fingerprints of values written on one
// path through requests Olympos applied.
type appliedValues map[string][]storedFingerprint

// appliedFingerprints loads the fingerprints of every value applied on a
// path of a vault, by any maker. They never leave the server.
func appliedFingerprints(ctx context.Context, q store.Querier, vaultID uuid.UUID, mount, secretPath string) (appliedValues, error) {
	rows, err := q.Query(ctx, `SELECT ci.id, ci.key, ci.hmac_fingerprint, ci.fingerprint_version, cr.maker_principal_id FROM change_items ci
		JOIN change_requests cr ON cr.id = ci.cr_id
		WHERE cr.vault_id=$1 AND cr.status='applied'
		  AND ci.mount=$2 AND ci.path=$3 AND ci.op IN ('create','replace') AND ci.hmac_fingerprint <> ''`,
		vaultID, mount, secretPath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := appliedValues{}
	for rows.Next() {
		var key string
		var s storedFingerprint
		if err := rows.Scan(&s.id, &key, &s.fp, &s.version, &s.maker); err != nil {
			return nil, err
		}
		out[key] = append(out[key], s)
	}
	return out, rows.Err()
}

// matches returns the stored values of key equal to value: version-2 rows
// by fp (the value's itemFingerprint), version-1 rows by the old unbound
// form, which is computed here only when such a row exists and is never
// returned, logged or stored. With maker set, only that maker's values
// count: a maker learns nothing about values written by others (design,
// decision 1 after approval).
func (s appliedValues) matches(h *secrets.Fingerprinter, key, fp string, value []byte, maker uuid.UUID) []storedFingerprint {
	var out []storedFingerprint
	legacy := ""
	for _, r := range s[key] {
		if maker != uuid.Nil && r.maker != maker {
			continue
		}
		switch r.version {
		case 2:
			if r.fp == fp {
				out = append(out, r)
			}
		case 1:
			if legacy == "" {
				legacy = h.Fingerprint(value)
			}
			if r.fp == legacy {
				out = append(out, r)
			}
		}
	}
	return out
}
