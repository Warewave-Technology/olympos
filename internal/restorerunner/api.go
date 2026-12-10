package restorerunner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/gateway"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/store"
	"github.com/Warewave-Technology/olympos/internal/version"
)

// TokenTTL is how long a runner's install token lasts.
const TokenTTL = time.Hour

// maxLabel bounds an image approval's label.
const maxLabel = 100

// API serves Settings › Restore runners: /api/v1/restore-runners, for
// global admins only.
type API struct {
	Svc *Service
	CA  *pki.CA
	// GatewayURL is agentGatewayURL: where runners enroll and connect.
	GatewayURL string
	// Version is the server's version, for the package of the install
	// command; empty: version.Version.
	Version string
	Log     *slog.Logger
	Now     func() time.Time
}

// Routes mounts the module under /api/v1.
func (a *API) Routes(r chi.Router) {
	r.Route("/restore-runners", func(r chi.Router) {
		r.Use(httpx.RequireAny(authz.PermAdmin))
		r.Get("/", a.list)
		r.Post("/", a.create)
		r.Get("/images", a.listImages)
		r.Post("/images", a.approveImage)
		r.Delete("/images/{id}", a.removeImage)
		r.Patch("/{id}", a.patch)
		r.Delete("/{id}", a.remove)
		r.Post("/{id}/token", a.newToken)
		r.Post("/{id}/revoke", a.revoke)
	})
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// admin is the per-handler check: an admin of scope all. RequireAny lets an
// admin of one environment through; runners are not scoped.
func admin(w http.ResponseWriter, r *http.Request) bool {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "restore runners need admin with scope all")
		return false
	}
	return true
}

// PendingCleanup is a test's data that a runner has not confirmed removed
// yet (restore_test_runs.cleanup_state pending).
type PendingCleanup struct {
	RunID string `json:"run_id"`
	// JobID and TargetService name the test whose data is left; the run
	// is told apart by ScheduledFor (a scheduled run's slot) or, for a
	// manual run (ScheduledFor null), CreatedAt.
	JobID         string     `json:"job_id"`
	TargetService string     `json:"target_service"`
	ScheduledFor  *time.Time `json:"scheduled_for"`
	CreatedAt     time.Time  `json:"created_at"`
}

// TestHistoryLink is the page of a test run's history (the link of the
// restore_test.* events).
func TestHistoryLink(job, run uuid.UUID) string {
	return "/backups/restore-tests?job=" + job.String() + "&run=" + run.String()
}

// Runner is the API shape of a restore runner.
type Runner struct {
	ID             uuid.UUID `json:"id"`
	Name           string    `json:"name"`
	Status         string    `json:"status"`
	SourceCIDR     *string   `json:"source_cidr"`
	CapDiskBytes   *int64    `json:"cap_disk_bytes"`
	CapMemoryBytes *int64    `json:"cap_memory_bytes"`
	// What the runner said in its last hello (and Capacity report).
	Version        string     `json:"version"`
	DockerVersion  string     `json:"docker_version"`
	Arch           string     `json:"arch"`
	DockerUserns   bool       `json:"docker_userns"`
	QuotaOK        bool       `json:"quota_ok"`
	CPUs           *int32     `json:"cpus"`
	MemoryBytes    *int64     `json:"memory_bytes"`
	FreeDiskBytes  *int64     `json:"free_disk_bytes"`
	LastSeenAt     *time.Time `json:"last_seen_at"`
	LastPeer       string     `json:"last_peer"`
	CertExpiresAt  *time.Time `json:"cert_expires_at"`
	TokenExpiresAt *time.Time `json:"token_expires_at"`
	CreatedAt      time.Time  `json:"created_at"`
	// Running counts the tests it runs (starting or running), and
	// PendingCleanups lists the runs whose data it has not removed yet.
	Running         int              `json:"running"`
	PendingCleanups []PendingCleanup `json:"pending_cleanups"`
}

const runnerSelect = `SELECT id, name, status, source_cidr::text, cap_disk_bytes, cap_memory_bytes, version, docker_version, arch,
	docker_userns, quota_ok, cpus, memory_bytes, free_disk_bytes, last_seen_at, last_peer, cert_expires_at,
	CASE WHEN status = 'pending' AND token_hash IS NOT NULL THEN token_expires_at END, created_at,
	(SELECT count(*) FROM restore_test_runs x WHERE x.runner_id = restore_runners.id AND x.status IN ('starting', 'running'))::int,
	COALESCE((SELECT jsonb_agg(jsonb_build_object('run_id', x.id, 'job_id', x.job_id, 'target_service', t.service,
			'scheduled_for', x.scheduled_for, 'created_at', x.created_at) ORDER BY x.created_at, x.id)
		FROM restore_test_runs x JOIN backup_jobs j ON j.id = x.job_id JOIN targets t ON t.id = j.target_id
		WHERE x.runner_id = restore_runners.id AND x.cleanup_state = 'pending'), '[]')
	FROM restore_runners`

func scanRunners(rows pgx.Rows) ([]Runner, error) {
	defer rows.Close()
	out := []Runner{}
	for rows.Next() {
		x := Runner{PendingCleanups: []PendingCleanup{}}
		var pending []PendingCleanup
		if err := rows.Scan(&x.ID, &x.Name, &x.Status, &x.SourceCIDR, &x.CapDiskBytes, &x.CapMemoryBytes, &x.Version, &x.DockerVersion, &x.Arch,
			&x.DockerUserns, &x.QuotaOK, &x.CPUs, &x.MemoryBytes, &x.FreeDiskBytes, &x.LastSeenAt, &x.LastPeer, &x.CertExpiresAt,
			&x.TokenExpiresAt, &x.CreatedAt, &x.Running, &pending); err != nil {
			return nil, err
		}
		x.PendingCleanups = append(x.PendingCleanups, pending...)
		out = append(out, x)
	}
	return out, rows.Err()
}

func (a *API) load(ctx context.Context, q store.Querier, id uuid.UUID) (*Runner, error) {
	rows, err := q.Query(ctx, runnerSelect+` WHERE id = $1`, id)
	if err != nil {
		return nil, err
	}
	rs, err := scanRunners(rows)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, store.ErrNotFound
	}
	return &rs[0], nil
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	rows, err := a.Svc.DB.Query(r.Context(), runnerSelect+` ORDER BY name`)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	rs, err := scanRunners(rows)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": rs})
}

// InstallResponse carries a runner's one-time install command.
type InstallResponse struct {
	Runner    *Runner   `json:"runner"`
	Command   string    `json:"command"`
	ExpiresAt time.Time `json:"expires_at"`
}

// nameRe is the database's check of restore_runners.name.
var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// optional is a PATCH field: absent (Set false), null (Set, Value nil), or
// a value.
type optional[T any] struct {
	Set   bool
	Value *T
}

func (o *optional[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if bytes.Equal(b, []byte("null")) {
		o.Value = nil
		return nil
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

type runnerSettings struct {
	SourceCIDR     optional[string] `json:"source_cidr"`
	CapDiskBytes   optional[int64]  `json:"cap_disk_bytes"`
	CapMemoryBytes optional[int64]  `json:"cap_memory_bytes"`
}

// check validates the settings that are set and returns the source
// network in its canonical form ("" clears it), with the field errors.
func (s *runnerSettings) check() (cidr *string, fields map[string]string) {
	fields = map[string]string{}
	if s.SourceCIDR.Set && s.SourceCIDR.Value != nil && strings.TrimSpace(*s.SourceCIDR.Value) != "" {
		p, err := netip.ParsePrefix(strings.TrimSpace(*s.SourceCIDR.Value))
		if err != nil {
			fields["source_cidr"] = "Use a network in CIDR form, for example 10.20.0.0/24."
		} else {
			c := p.Masked().String()
			cidr = &c
		}
	}
	for name, v := range map[string]optional[int64]{"cap_disk_bytes": s.CapDiskBytes, "cap_memory_bytes": s.CapMemoryBytes} {
		if v.Set && v.Value != nil && *v.Value <= 0 {
			fields[name] = "Must be more than zero, or empty for no cap."
		}
	}
	return cidr, fields
}

type createReq struct {
	Name string `json:"name"`
	runnerSettings
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var req createReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	cidr, fields := req.check()
	if !nameRe.MatchString(req.Name) {
		fields["name"] = "Use lowercase letters, digits and dashes (max 63), starting with a letter or digit."
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "invalid runner", fields)
		return
	}
	token, hash, err := newToken()
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	exp := a.now().Add(TokenTTL)
	var id uuid.UUID
	err = store.Tx(r.Context(), a.Svc.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `INSERT INTO restore_runners (name, token_hash, token_expires_at, source_cidr, cap_disk_bytes,
				cap_memory_bytes, created_by)
			VALUES ($1, $2, $3, $4::cidr, $5, $6, $7) RETURNING id`, req.Name, hash, exp, cidr, req.CapDiskBytes.Value, req.CapMemoryBytes.Value,
			httpx.ActorID(r)).Scan(&id); err != nil {
			return err
		}
		return httpx.Record(r, tx, "restore_runner.created", "restore_runner", id.String(), nil, map[string]any{"name": req.Name,
			"source_cidr": cidr, "cap_disk_bytes": req.CapDiskBytes.Value, "cap_memory_bytes": req.CapMemoryBytes.Value})
	})
	if store.IsUniqueViolation(err) {
		httpx.FieldErrors(w, "invalid runner", map[string]string{"name": "A runner with this name already exists."})
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	a.install(w, r, http.StatusCreated, id, token, exp)
}

func (a *API) install(w http.ResponseWriter, r *http.Request, code int, id uuid.UUID, token string, exp time.Time) {
	run, err := a.load(r.Context(), a.Svc.DB, id)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, code, InstallResponse{Runner: run, Command: a.installCommand(token), ExpiresAt: exp})
}

// newToken returns an install token ("olyr_" and 32 random bytes) and its
// hash.
func newToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = "olyr_" + base64.RawURLEncoding.EncodeToString(b)
	return token, gateway.HashToken(token), nil
}

// debVersion is the version in the runner .deb's name as the release
// publishes it: no leading v, and a pre-release after a dot. nfpm names
// the file x.y.z~pre (the version inside the package keeps the tilde, so
// that a pre-release sorts first), but GitHub turns "~" in asset names
// into ".", and the release workflow renames the files that way first.
func debVersion(v string) string {
	v = strings.TrimPrefix(v, "v")
	if base, pre, ok := strings.Cut(v, "-"); ok {
		return base + "." + pre
	}
	return v
}

// installCommand is what the admin runs on the runner's VM: the package
// for the VM's architecture, then the enrollment, with the internal CA
// whole (it pins the first contact, as the agent's serverCA does) and the
// token on standard input, never in argv.
func (a *API) installCommand(token string) string {
	v := a.Version
	if v == "" {
		v = version.Version
	}
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.CA.Cert.Raw}))
	return "sudo apt install ./olympos-runner_" + debVersion(v) + "-1_$(dpkg --print-architecture).deb\n" +
		"sudo -u olympos-runner olympos-runner enroll --server " + a.GatewayURL + " --ca " + ca + " <<< '" + token + "'"
}

// runnerState locks the runner's row and returns its status.
func runnerState(ctx context.Context, tx pgx.Tx, id uuid.UUID) (string, error) {
	var st string
	err := tx.QueryRow(ctx, `SELECT status FROM restore_runners WHERE id = $1 FOR UPDATE`, id).Scan(&st)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", store.ErrNotFound
	}
	return st, err
}

// errConflict answers 409 with its message.
type errConflict string

func (e errConflict) Error() string { return string(e) }

// done writes the error of a handler's transaction: 404, 409 or 500.
func (a *API) done(w http.ResponseWriter, r *http.Request, err error) bool {
	var c errConflict
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrNotFound):
		httpx.NotFound(w)
	case errors.As(err, &c):
		httpx.Error(w, http.StatusConflict, c.Error())
	default:
		httpx.Internal(w, r, a.Log, err)
	}
	return false
}

// newToken issues a pending runner's install token again (the first one
// expired or was lost); the previous one stops working. A runner that
// connected once is re-added instead: revoke it and add a new one.
func (a *API) newToken(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	token, hash, err := newToken()
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	exp := a.now().Add(TokenTTL)
	err = store.Tx(r.Context(), a.Svc.DB, func(tx pgx.Tx) error {
		st, err := runnerState(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if st != "pending" {
			return errConflict("only a pending runner gets a new install command; revoke this one and add the runner again")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE restore_runners SET token_hash = $2, token_expires_at = $3 WHERE id = $1`, id, hash, exp); err != nil {
			return err
		}
		return httpx.Record(r, tx, "restore_runner.token", "restore_runner", id.String(), nil, map[string]any{"expires_at": exp})
	})
	if !a.done(w, r, err) {
		return
	}
	a.install(w, r, http.StatusOK, id, token, exp)
}

// patch changes a runner's source network and caps. A changed source
// network clears the stream claim and drops the stream on this replica:
// the replica that holds it drops it at its next Seen, and the runner is
// checked against the new network when it reconnects.
func (a *API) patch(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	var req runnerSettings
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	cidr, fields := req.check()
	if len(fields) > 0 {
		httpx.FieldErrors(w, "invalid runner", fields)
		return
	}
	var cidrChanged bool
	err := store.Tx(r.Context(), a.Svc.DB, func(tx pgx.Tx) error {
		st, err := runnerState(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if st == "revoked" {
			return errConflict("the runner is revoked")
		}
		details := map[string]any{}
		if req.SourceCIDR.Set {
			// The row is locked (runnerState): the old network is read here.
			if err := tx.QueryRow(r.Context(), `SELECT source_cidr IS DISTINCT FROM $2::cidr FROM restore_runners WHERE id = $1`,
				id, cidr).Scan(&cidrChanged); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE restore_runners SET source_cidr = $2::cidr,
					stream_replica = CASE WHEN $3 THEN NULL ELSE stream_replica END,
					stream_seen_at = CASE WHEN $3 THEN NULL ELSE stream_seen_at END
				WHERE id = $1`, id, cidr, cidrChanged); err != nil {
				return err
			}
			details["source_cidr"] = cidr
		}
		if req.CapDiskBytes.Set {
			if _, err := tx.Exec(r.Context(), `UPDATE restore_runners SET cap_disk_bytes = $2 WHERE id = $1`, id, req.CapDiskBytes.Value); err != nil {
				return err
			}
			details["cap_disk_bytes"] = req.CapDiskBytes.Value
		}
		if req.CapMemoryBytes.Set {
			if _, err := tx.Exec(r.Context(), `UPDATE restore_runners SET cap_memory_bytes = $2 WHERE id = $1`, id, req.CapMemoryBytes.Value); err != nil {
				return err
			}
			details["cap_memory_bytes"] = req.CapMemoryBytes.Value
		}
		return httpx.Record(r, tx, "restore_runner.changed", "restore_runner", id.String(), nil, details)
	})
	if !a.done(w, r, err) {
		return
	}
	if cidrChanged && a.Svc.Gateway != nil {
		a.Svc.Gateway.DisconnectRunner(id)
	}
	run, err := a.load(r.Context(), a.Svc.DB, id)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, run)
}

// revoke denies the runner's certificates and drops its stream; its token
// stops working. Irreversible: the runner is added again as a new one. The
// stream is dropped here, and the cleared claim makes the replica that
// holds it drop it at its next Seen (within one ping). The runner's pending
// cleanups are abandoned: the server can no longer remove that data.
func (a *API) revoke(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	err := store.Tx(r.Context(), a.Svc.DB, func(tx pgx.Tx) error {
		st, err := runnerState(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if st == "revoked" {
			return errConflict("the runner is revoked already")
		}
		if err := a.Svc.Gateway.RevokeRunner(r.Context(), tx, id); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE restore_runners SET stream_replica = NULL, stream_seen_at = NULL WHERE id = $1`, id); err != nil {
			return err
		}
		abandoned, err := abandonCleanups(r, tx, id)
		if err != nil {
			return err
		}
		return httpx.Record(r, tx, "restore_runner.revoked", "restore_runner", id.String(), nil, map[string]any{"previous_status": st,
			"abandoned_cleanups": abandoned})
	})
	if !a.done(w, r, err) {
		return
	}
	// Again after commit: a stream that attached before it saw the old row.
	a.Svc.Gateway.DisconnectRunner(id)
	w.WriteHeader(http.StatusNoContent)
}

// abandonCleanups marks the pending cleanups of a revoked runner abandoned
// (in the revoke's transaction) and sends restore_test.cleanup_abandoned
// for each, to the job's channel when it has one, and records it in the
// activity log, by the admin who revoked (as the restore test worker
// records a removal it finds abandoned). It returns their run ids.
func abandonCleanups(r *http.Request, tx pgx.Tx, runnerID uuid.UUID) ([]string, error) {
	ctx := r.Context()
	type run struct {
		id, job, clusterID       uuid.UUID
		channel                  *uuid.UUID
		ns, svc, cluster, runner string
	}
	rows, err := tx.Query(ctx, `WITH a AS (
			UPDATE restore_test_runs SET cleanup_state = 'abandoned' WHERE runner_id = $1 AND cleanup_state = 'pending'
			RETURNING id, job_id, runner_name)
		SELECT a.id, a.job_id, c.id, j.notify_channel_id, t.namespace, t.service, c.name, COALESCE(NULLIF(a.runner_name, ''), r.name)
		FROM a JOIN backup_jobs j ON j.id = a.job_id JOIN targets t ON t.id = j.target_id JOIN clusters c ON c.id = t.cluster_id
		JOIN restore_runners r ON r.id = $1
		ORDER BY a.id`, runnerID)
	if err != nil {
		return nil, err
	}
	runs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (run, error) {
		var x run
		err := row.Scan(&x.id, &x.job, &x.clusterID, &x.channel, &x.ns, &x.svc, &x.cluster, &x.runner)
		return x, err
	})
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(runs))
	for _, x := range runs {
		ids = append(ids, x.id.String())
		if err := httpx.Record(r, tx, notify.RestoreTestCleanupAbandoned, "restore_test_run", x.id.String(), &x.clusterID,
			map[string]any{"job_id": x.job.String(), "runner": x.runner}); err != nil {
			return nil, err
		}
		subject := x.ns + "/" + x.svc
		if err := notify.Emit(ctx, tx, notify.Event{Type: notify.RestoreTestCleanupAbandoned,
			Key: notify.RestoreTestCleanupAbandoned + ":" + x.id.String(), ChannelID: x.channel,
			Title: "Restore test data left on a revoked runner: " + subject, Link: TestHistoryLink(x.job, x.id),
			Fields: map[string]string{"cluster": x.cluster, "target": subject, "runner": x.runner,
				"what to do": "wipe or destroy the runner's VM: the restored data stays on it"},
			Payload: map[string]any{"job_id": x.job.String(), "restore_test_run_id": x.id.String()}}); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// remove deletes a revoked runner. Its certificates stay on the deny list
// (revoked_certs.runner_id is not a foreign key).
func (a *API) remove(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	err := store.Tx(r.Context(), a.Svc.DB, func(tx pgx.Tx) error {
		var name, st string
		err := tx.QueryRow(r.Context(), `SELECT name, status FROM restore_runners WHERE id = $1 FOR UPDATE`, id).Scan(&name, &st)
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if st != "revoked" {
			return errConflict("only a revoked runner can be deleted; revoke it first")
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM restore_runners WHERE id = $1`, id); err != nil {
			return err
		}
		return httpx.Record(r, tx, "restore_runner.deleted", "restore_runner", id.String(), nil, map[string]any{"name": name})
	})
	if !a.done(w, r, err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------- images

func (a *API) listImages(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	out := OlymposImages()
	rows, err := a.Svc.DB.Query(r.Context(), `SELECT id::text, engine, line, image, label FROM restore_runner_images ORDER BY engine, line, added_at, id`)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		im := Image{Source: SourceAdmin}
		if err := rows.Scan(&im.ID, &im.Engine, &im.Line, &im.Image, &im.Label); err != nil {
			httpx.Internal(w, r, a.Log, err)
			return
		}
		out = append(out, im)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out})
}

type approveReq struct {
	Engine string `json:"engine"`
	Line   string `json:"line"`
	Image  string `json:"image"`
	Label  string `json:"label"`
}

// approveImage adds an image a restore test of a line may run, by digest
// only.
func (a *API) approveImage(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var req approveReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Engine, req.Line, req.Image, req.Label = strings.TrimSpace(req.Engine), strings.TrimSpace(req.Line), strings.TrimSpace(req.Image), strings.TrimSpace(req.Label)
	fields := map[string]string{}
	re, known := lineRe[req.Engine]
	switch {
	case !known:
		fields["engine"] = "Use postgresql or clickhouse."
	case !re.MatchString(req.Line) && req.Engine == EnginePostgreSQL:
		fields["line"] = "Use the major version, for example 16."
	case !re.MatchString(req.Line):
		fields["line"] = "Use the release line, for example 25.8."
	}
	if !digestRe.MatchString(req.Image) {
		fields["image"] = "Pin the image by digest: <repository>@sha256:<64 hex digits>."
	}
	if len(req.Label) > maxLabel {
		fields["label"] = "At most 100 characters."
	}
	if len(fields) > 0 {
		httpx.FieldErrors(w, "invalid image", fields)
		return
	}
	for _, own := range olymposImages {
		if own.Engine == req.Engine && own.Line == req.Line && own.Image == req.Image {
			httpx.Error(w, http.StatusConflict, "this is Olympos's own image for the line")
			return
		}
	}
	im := Image{Engine: req.Engine, Line: req.Line, Image: req.Image, Label: req.Label, Source: SourceAdmin}
	err := store.Tx(r.Context(), a.Svc.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `INSERT INTO restore_runner_images (engine, line, image, label, added_by) VALUES ($1, $2, $3, $4, $5)
			RETURNING id::text`, im.Engine, im.Line, im.Image, im.Label, httpx.ActorID(r)).Scan(&im.ID); err != nil {
			return err
		}
		return httpx.Record(r, tx, "restore_runner_image.approved", "restore_runner_image", im.ID, nil,
			map[string]any{"engine": im.Engine, "line": im.Line, "image": im.Image, "label": im.Label})
	})
	if store.IsUniqueViolation(err) {
		httpx.Error(w, http.StatusConflict, "this image is approved for the line already")
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, im)
}

// removeImage withdraws an approval. Olympos's own images cannot be
// removed.
func (a *API) removeImage(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	err := store.Tx(r.Context(), a.Svc.DB, func(tx pgx.Tx) error {
		var engine, line, image string
		err := tx.QueryRow(r.Context(), `DELETE FROM restore_runner_images WHERE id = $1 RETURNING engine, line, image`, id).Scan(&engine, &line, &image)
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		return httpx.Record(r, tx, "restore_runner_image.removed", "restore_runner_image", id.String(), nil,
			map[string]any{"engine": engine, "line": line, "image": image})
	})
	if !a.done(w, r, err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
