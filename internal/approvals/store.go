package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/environment"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// VaultInfo is what change requests need to know about a vault.
type VaultInfo struct {
	ID          uuid.UUID
	ClusterID   uuid.UUID
	ClusterName string
	Labels      map[string]string
	Name        string // <namespace>/<service>
	Provider    string
	Status      string
	Mounts      map[string]bool // managed KV v2 mounts
}

type kvMount struct {
	Path    string `json:"path"`
	Version int    `json:"version"`
	Managed bool   `json:"managed"`
}

// loadVaultAny is LoadVault including revoked clusters (closing requests).
func loadVaultAny(ctx context.Context, q store.Querier, id uuid.UUID) (VaultInfo, error) {
	return loadVault(ctx, q, id, true)
}

// LoadVault returns the vault with its cluster labels.
func LoadVault(ctx context.Context, q store.Querier, id uuid.UUID) (VaultInfo, error) {
	return loadVault(ctx, q, id, false)
}

func loadVault(ctx context.Context, q store.Querier, id uuid.UUID, revoked bool) (VaultInfo, error) {
	var v VaultInfo
	var ns, svc string
	var mounts []byte
	err := q.QueryRow(ctx, `SELECT v.id, t.cluster_id, c.name, c.labels, t.namespace, t.service, v.provider, v.status, v.kv_mounts
		FROM vaults v JOIN targets t ON t.id = v.target_id JOIN clusters c ON c.id = t.cluster_id
		WHERE v.id = $1 AND ($2 OR c.status <> 'revoked')`, id, revoked).
		Scan(&v.ID, &v.ClusterID, &v.ClusterName, &v.Labels, &ns, &svc, &v.Provider, &v.Status, &mounts)
	if err != nil {
		return v, store.NotFound(err)
	}
	v.Name = ns + "/" + svc
	var ms []kvMount
	_ = json.Unmarshal(mounts, &ms)
	v.Mounts = map[string]bool{}
	for _, m := range ms {
		if m.Managed && m.Version == 2 {
			v.Mounts[NormalizeMount(m.Path)] = true
		}
	}
	return v, nil
}

// VaultLockKey is the transaction-level advisory lock taken while a change
// request writes to a vault and while drift is evaluated, so a version
// produced by Olympos is never mistaken for an unmanaged write.
const VaultLockSQL = `SELECT pg_advisory_xact_lock(hashtextextended('olympos-vault:' || $1::text, 0))`

// Session-level form of VaultLockSQL (same key).
const (
	vaultTryLockSQL = `SELECT pg_try_advisory_lock(hashtextextended('olympos-vault:' || $1::text, 0))`
	vaultUnlockSQL  = `SELECT pg_advisory_unlock(hashtextextended('olympos-vault:' || $1::text, 0))`
)

// errVaultBusy: another change to the vault is being applied.
var errVaultBusy = errors.New("another change to this vault is being applied; try again in a moment")

// vaultLockWait bounds how long an approval waits for the vault lock.
var vaultLockWait = 15 * time.Second

// vaultSession holds the vault lock on a dedicated connection across the
// two apply transactions and the Vault call. Both transactions run on that
// connection (advisory locks are re-entrant within a session), so a lock
// holder never needs a second pool connection; session-level and
// transaction-level locks on the same key from other sessions exclude each
// other. A lost server drops the connection and with it the lock.
type vaultSession struct {
	conn    *pgxpool.Conn
	vaultID uuid.UUID
}

// lockVaultSession takes the vault lock without queueing on it: it polls
// pg_try_advisory_lock and gives the connection back between attempts, so
// waiting approvals cannot drain the pool (security review #3). It returns
// errVaultBusy after vaultLockWait.
func lockVaultSession(ctx context.Context, db *store.DB, vaultID uuid.UUID) (*vaultSession, error) {
	deadline := time.Now().Add(vaultLockWait)
	for {
		actx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := db.Acquire(actx)
		cancel()
		if err != nil {
			return nil, err
		}
		var ok bool
		if err := conn.QueryRow(ctx, vaultTryLockSQL, vaultID).Scan(&ok); err != nil {
			conn.Release()
			return nil, err
		}
		if ok {
			return &vaultSession{conn: conn, vaultID: vaultID}, nil
		}
		conn.Release()
		if time.Now().After(deadline) {
			return nil, errVaultBusy
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Tx runs fn in a transaction on the locked connection.
func (s *vaultSession) Tx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Unlock releases the lock and the connection.
func (s *vaultSession) Unlock() {
	uctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.conn.Exec(uctx, vaultUnlockSQL, s.vaultID); err != nil {
		// Do not return a connection that may still hold the lock.
		_ = s.conn.Conn().Close(uctx)
	}
	s.conn.Release()
}

// LockVault takes VaultLockSQL in tx.
func LockVault(ctx context.Context, tx pgx.Tx, vaultID uuid.UUID) error {
	_, err := tx.Exec(ctx, VaultLockSQL, vaultID)
	return err
}

// ---------------------------------------------------------------- views

// VaultRef is the vault summary embedded in a change request.
type VaultRef struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"` // namespace/service
	Namespace   string    `json:"namespace"`
	ClusterName string    `json:"cluster_name"`
	Provider    string    `json:"provider"`
}

// ItemView is a change item as shown to anyone. It never carries a value:
// only the HMAC fingerprint.
type ItemView struct {
	ID          uuid.UUID `json:"id"`
	Mount       string    `json:"mount"`
	Path        string    `json:"path"`
	Key         *string   `json:"key"`
	Op          Op        `json:"op"`
	BaseVersion int       `json:"base_version"`
	Versions    []int     `json:"versions"`
	Fingerprint string    `json:"fingerprint"`
}

// EventView is one entry of the trail.
type EventView struct {
	At        time.Time      `json:"at"`
	Kind      string         `json:"kind"`
	ActorName string         `json:"actor_name"`
	Details   map[string]any `json:"details"`
}

// ChangeRequest is the API shape.
type ChangeRequest struct {
	ID                    uuid.UUID        `json:"id"`
	Vault                 VaultRef         `json:"vault"`
	Maker                 authz.Principal  `json:"maker"`
	Checker               *authz.Principal `json:"checker"`
	Justification         string           `json:"justification"`
	Status                Status           `json:"status"`
	CreatedAt             time.Time        `json:"created_at"`
	ExpiresAt             time.Time        `json:"expires_at"`
	DecidedAt             *time.Time       `json:"decided_at"`
	DecisionComment       string           `json:"decision_comment"`
	AppliedAt             *time.Time       `json:"applied_at"`
	Failure               string           `json:"failure"`
	FailureCode           string           `json:"failure_code"`
	CanApprove            bool             `json:"can_approve"`
	ApproveDisabledReason string           `json:"approve_disabled_reason"`
	CanCancel             bool             `json:"can_cancel"`
	// Mount and Path are the one secret path of the request. They are empty
	// for requests opened before v0.8 on several paths or without items, and
	// for open requests that lost a path collision during the upgrade.
	Mount               string                  `json:"mount"`
	Path                string                  `json:"path"`
	Environment         environment.Environment `json:"environment"`
	ProductionConfirmed bool                    `json:"production_confirmed"`
	Items               []ItemView              `json:"items"`
	Events              []EventView             `json:"events,omitempty"`
	// ReuseWarnings: new values equal to a value Olympos wrote on the same
	// key before, by anyone. Only GetRequest fills it, and only for a viewer
	// who may decide the request (never its maker, never the list).
	ReuseWarnings []ReuseWarning `json:"reuse_warnings,omitempty"`

	makerID   uuid.UUID
	checkerID *uuid.UUID
	labels    map[string]string
}

// ReuseWarning is a key whose new value equals the value of an earlier
// version written through Olympos. It never carries the fingerprint.
type ReuseWarning struct {
	Key     string `json:"key"`
	Version int    `json:"version"` // the vN that held this value
}

// Filter narrows ListRequests.
type Filter struct {
	VaultID      *uuid.UUID
	Status       string
	MakerID      *uuid.UUID
	WaitingForMe bool
	Limit        int
}

const crSelect = `SELECT cr.id, cr.vault_id, t.namespace || '/' || t.service, c.name, c.labels, v.provider,
	cr.maker_principal_id, cr.checker_principal_id, cr.justification, cr.status, cr.created_at, cr.expires_at,
	cr.decided_at, cr.decision_comment, cr.applied_at, cr.failure, cr.failure_code,
	COALESCE(cr.mount, ''), COALESCE(cr.path, ''), cr.production_confirmed
	FROM change_requests cr JOIN vaults v ON v.id = cr.vault_id JOIN targets t ON t.id = v.target_id
	JOIN clusters c ON c.id = t.cluster_id`

func scanCR(row pgx.Row) (*ChangeRequest, error) {
	cr := &ChangeRequest{}
	var st string
	err := row.Scan(&cr.ID, &cr.Vault.ID, &cr.Vault.Name, &cr.Vault.ClusterName, &cr.labels, &cr.Vault.Provider,
		&cr.makerID, &cr.checkerID, &cr.Justification, &st, &cr.CreatedAt, &cr.ExpiresAt,
		&cr.DecidedAt, &cr.DecisionComment, &cr.AppliedAt, &cr.Failure, &cr.FailureCode,
		&cr.Mount, &cr.Path, &cr.ProductionConfirmed)
	cr.Status = Status(st)
	cr.Environment = environment.Classify(cr.labels)
	cr.Vault.Namespace, _, _ = strings.Cut(cr.Vault.Name, "/")
	return cr, err
}

// ListRequests returns change requests visible to sub (read scope on the
// vault's cluster), newest first.
func ListRequests(ctx context.Context, q store.Querier, sub *authz.Subject, f Filter, now time.Time) ([]*ChangeRequest, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 200
	}
	rows, err := q.Query(ctx, crSelect+`
		WHERE c.status <> 'revoked' AND ($1::uuid IS NULL OR cr.vault_id = $1) AND ($2 = '' OR cr.status = $2)
		  AND ($3::uuid IS NULL OR cr.maker_principal_id = $3)
		ORDER BY cr.created_at DESC LIMIT $4`, f.VaultID, f.Status, f.MakerID, f.Limit*4)
	if err != nil {
		return nil, err
	}
	var all []*ChangeRequest
	for rows.Next() {
		cr, err := scanCR(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if sub.Can(authz.PermRead, cr.labels) {
			all = append(all, cr)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []*ChangeRequest{}
	for _, cr := range all {
		if err := fill(ctx, q, cr, sub, now, false); err != nil {
			return nil, err
		}
		if f.WaitingForMe && !cr.CanApprove {
			continue
		}
		out = append(out, cr)
		if len(out) >= f.Limit {
			break
		}
	}
	return out, nil
}

// GetRequest loads one change request with items and trail. Returns
// store.ErrNotFound when it does not exist or is outside sub's scope.
func GetRequest(ctx context.Context, q store.Querier, sub *authz.Subject, id uuid.UUID, now time.Time) (*ChangeRequest, error) {
	cr, err := scanCR(q.QueryRow(ctx, crSelect+` WHERE cr.id = $1 AND c.status <> 'revoked'`, id))
	if err != nil {
		return nil, store.NotFound(err)
	}
	if !sub.Can(authz.PermRead, cr.labels) {
		return nil, store.ErrNotFound
	}
	if err := fill(ctx, q, cr, sub, now, true); err != nil {
		return nil, err
	}
	// CanApprove is CheckDecide passing for sub, which excludes the maker.
	if cr.CanApprove {
		if cr.ReuseWarnings, err = reuseWarnings(ctx, q, cr.ID, cr.Vault.ID); err != nil {
			return nil, err
		}
	}
	return cr, nil
}

// reuseWarnings compares the new values of a request with every value
// Olympos applied on the same vault, mount, path and key, by any maker, and
// names the version that held each match (design, decision 1 after
// approval). For approvers only: fingerprints never leave this query. Only
// fingerprints of one form compare; submit gives a matching version-1 row
// the bound form (create).
func reuseWarnings(ctx context.Context, q store.Querier, crID, vaultID uuid.UUID) ([]ReuseWarning, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT ci.key, mv.version FROM change_items ci
		JOIN change_items old ON old.mount = ci.mount AND old.path = ci.path AND old.key = ci.key
		  AND old.fingerprint_version = ci.fingerprint_version AND old.hmac_fingerprint = ci.hmac_fingerprint AND old.op IN ('create','replace')
		JOIN change_requests ocr ON ocr.id = old.cr_id AND ocr.status = 'applied' AND ocr.vault_id = $2
		JOIN vault_managed_versions mv ON mv.vault_id = ocr.vault_id AND mv.mount = old.mount AND mv.path = old.path AND mv.cr_id = ocr.id
		WHERE ci.cr_id = $1 AND ci.op IN ('create','replace') AND ci.hmac_fingerprint <> ''
		ORDER BY ci.key, mv.version`, crID, vaultID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReuseWarning
	for rows.Next() {
		var w ReuseWarning
		if err := rows.Scan(&w.Key, &w.Version); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// showFingerprints is true only while the request is open and only for the
// maker and whoever may decide it: a fingerprint is a guess oracle for anyone
// else who can read the vault. It reads cr.Maker and cr.labels, so call it
// after the maker is loaded.
func showFingerprints(sub *authz.Subject, cr *ChangeRequest, now time.Time) bool {
	switch cr.Status {
	case StatusPending, StatusApproved, StatusApplying:
	default:
		return false
	}
	if sub.Principal.SameAs(cr.Maker) {
		return true
	}
	return CheckDecide(sub, cr.Maker, cr.labels, cr.Status, cr.ExpiresAt, now) == nil
}

func fill(ctx context.Context, q store.Querier, cr *ChangeRequest, sub *authz.Subject, now time.Time, events bool) error {
	var err error
	if cr.Maker, err = authz.GetPrincipal(ctx, q, cr.makerID); err != nil {
		return err
	}
	if cr.checkerID != nil {
		p, err := authz.GetPrincipal(ctx, q, *cr.checkerID)
		if err != nil {
			return err
		}
		cr.Checker = &p
	}
	if err := CheckDecide(sub, cr.Maker, cr.labels, cr.Status, cr.ExpiresAt, now); err != nil {
		cr.ApproveDisabledReason = err.Error()
	} else {
		cr.CanApprove = true
	}
	cr.CanCancel = CheckCancel(sub, cr.Maker, cr.Status) == nil
	show := showFingerprints(sub, cr, now)
	// Values are never selected here: only the fingerprint.
	rows, err := q.Query(ctx, `SELECT id, mount, path, key, op, base_version, versions, hmac_fingerprint
		FROM change_items WHERE cr_id = $1 ORDER BY created_at, id`, cr.ID)
	if err != nil {
		return err
	}
	cr.Items = []ItemView{}
	for rows.Next() {
		var it ItemView
		var op string
		if err := rows.Scan(&it.ID, &it.Mount, &it.Path, &it.Key, &op, &it.BaseVersion, &it.Versions, &it.Fingerprint); err != nil {
			rows.Close()
			return err
		}
		it.Op = Op(op)
		if !show {
			it.Fingerprint = ""
		}
		if it.Versions == nil {
			it.Versions = []int{}
		}
		cr.Items = append(cr.Items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !events {
		return nil
	}
	rows, err = q.Query(ctx, `SELECT e.at, e.kind, COALESCE(NULLIF(p.display_name_snapshot,''), p.upn_snapshot, ''), e.details
		FROM change_events e LEFT JOIN principals p ON p.id = e.actor_principal_id WHERE e.cr_id = $1 ORDER BY e.at, e.id`, cr.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	cr.Events = []EventView{}
	for rows.Next() {
		var ev EventView
		var d []byte
		if err := rows.Scan(&ev.At, &ev.Kind, &ev.ActorName, &d); err != nil {
			return err
		}
		_ = json.Unmarshal(d, &ev.Details)
		if ev.ActorName == "" {
			ev.ActorName = "Olympos"
		}
		cr.Events = append(cr.Events, ev)
	}
	return rows.Err()
}

// lockedCR is the state read under FOR UPDATE.
type lockedCR struct {
	ID        uuid.UUID
	VaultID   uuid.UUID
	MakerID   uuid.UUID
	Status    Status
	ExpiresAt time.Time
}

var errNotFound = errors.New("not found")

func lockCR(ctx context.Context, tx pgx.Tx, id uuid.UUID) (lockedCR, error) {
	var c lockedCR
	var st string
	err := tx.QueryRow(ctx, `SELECT id, vault_id, maker_principal_id, status, expires_at FROM change_requests WHERE id = $1 FOR UPDATE`, id).
		Scan(&c.ID, &c.VaultID, &c.MakerID, &st, &c.ExpiresAt)
	c.Status = Status(st)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, errNotFound
	}
	return c, err
}

// scrub drops sealed values of a request (terminal states). The migration
// trigger does the same; this is explicit so the code does not rely on it.
func scrub(ctx context.Context, q store.Querier, crID uuid.UUID) error {
	_, err := q.Exec(ctx, `UPDATE change_items SET sealed_value = NULL, wrapped_dek = NULL WHERE cr_id = $1`, crID)
	return err
}

func addEvent(ctx context.Context, q store.Querier, crID uuid.UUID, actor *uuid.UUID, kind string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	d, err := json.Marshal(details)
	if err != nil {
		return err
	}
	// clock_timestamp(): several events of one transaction keep their order.
	_, err = q.Exec(ctx, `INSERT INTO change_events (cr_id, at, actor_principal_id, kind, details) VALUES ($1, clock_timestamp(), $2, $3, $4)`, crID, actor, kind, d)
	return err
}

// pathLockIndex is the partial unique index that allows one open request per
// (vault, mount, path).
const pathLockIndex = "change_requests_path_open"

// openRequestOnPath returns the id of the open (pending, approved or
// applying) request on the path, or nil when the path is free.
func openRequestOnPath(ctx context.Context, q store.Querier, vaultID uuid.UUID, mount, path string) (*uuid.UUID, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `SELECT id FROM change_requests
		WHERE vault_id = $1 AND mount = $2 AND path = $3 AND status IN ('pending','approved','applying')
		ORDER BY created_at LIMIT 1`, vaultID, mount, path).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func isPathLocked(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505" && pe.ConstraintName == pathLockIndex
}
