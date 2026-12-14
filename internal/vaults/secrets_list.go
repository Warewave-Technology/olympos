package vaults

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/httpx"
)

// SecretRow is one secret of GET /vaults/{id}/secrets. Key names are
// counted, never listed, and values are never read.
type SecretRow struct {
	Mount         string     `json:"mount"`
	Path          string     `json:"path"`
	Keys          int        `json:"keys"`
	Version       int        `json:"version"`
	ChangedAt     *time.Time `json:"changed_at"`
	WrittenBy     Writer     `json:"written_by"`
	Status        string     `json:"status"`
	OpenRequestID *uuid.UUID `json:"open_request_id"`
}

// SecretsPage is the response of GET /vaults/{id}/secrets.
type SecretsPage struct {
	Items   []SecretRow    `json:"items"`
	Total   int            `json:"total"`
	Page    int            `json:"page"`
	PerPage int            `json:"per_page"`
	Counts  map[string]int `json:"counts"` // waiting, drift, not_changed_180d
	Folders []string       `json:"folders"`
	// FoldersTruncated: the vault has more than maxFolders folders; Folders
	// holds the first maxFolders in byte order.
	FoldersTruncated bool `json:"folders_truncated"`
}

// Secret statuses. A secret can be in several at once; the displayed one is
// the first that applies, in this order. secretsBase decides it (status_rank)
// and secretsStatusSQL names it, so the status sort and the displayed status
// come from the same CASE.
const (
	StatusWaiting      = "waiting"
	StatusDrift        = "drift"
	StatusNeverChanged = "never_changed"
)

// notChangedFor is the age behind counts.not_changed_180d.
const notChangedFor = 180 * 24 * time.Hour

// maxFolders bounds SecretsPage.Folders.
const maxFolders = 500

// secretsSort maps a sort parameter to its ORDER BY over the columns of
// secretsBase; %[1]s is ASC or DESC. Every sort ends with mount, path
// ascending (secretsTieBreak). Byte order (COLLATE "C") keeps paths in the
// order a program would sort them, whatever the database's locale.
var secretsSort = map[string]string{
	"path":       `mount COLLATE "C" %[1]s, path COLLATE "C" %[1]s`,
	"keys":       `nkeys %[1]s`,
	"version":    `current_version %[1]s`,
	"changed":    `updated_time %[1]s NULLS LAST`,
	"written_by": `kind %[1]s, lower(maker_sort) %[1]s`,
	"status":     `status_rank %[1]s`,
}

const secretsTieBreak = `, mount COLLATE "C", path COLLATE "C"`

// secretsStatusSQL names status_rank: 0 waiting, 1 drift, 2 never_changed,
// 3 none ("").
var secretsStatusSQL = `(ARRAY['` + StatusWaiting + `', '` + StatusDrift + `', '` + StatusNeverChanged + `', ''])[status_rank + 1]`

// secretsBase is every indexed secret of the vault ($1), or of one mount
// ($4), joined on (mount, path) with:
//   - the managed version of current_version and its request's maker and
//     checker (written_by);
//   - the open change request (at most one per path: the partial unique
//     index change_requests_path_open);
//   - the open drift finding of this vault ($2 cluster, $3 control id).
//
// It reads no value and no fingerprint: change_items is not joined.
var secretsBase = `SELECT i.mount, i.path, i.keys, cardinality(i.keys) AS nkeys, i.current_version, i.updated_time,
		i.current_version <= i.baseline_version AS never_changed,
		mv.cr_id AS write_cr,
		CASE WHEN mv.cr_id IS NOT NULL THEN 'olympos'
		     WHEN i.current_version <= i.baseline_version THEN 'imported'
		     ELSE 'outside' END AS kind,
		mk.display_name_snapshot AS mk_display, mk.upn_snapshot AS mk_upn, mk.subject AS mk_subject,
		ck.display_name_snapshot AS ck_display, ck.upn_snapshot AS ck_upn, ck.subject AS ck_subject,
		` + writerSortSQL("mk") + ` AS maker_sort,
		o.id AS open_id,
		d.id IS NOT NULL AS drift,
		-- The displayed status: the first that applies (secretsStatusSQL).
		CASE WHEN o.id IS NOT NULL THEN 0
		     WHEN d.id IS NOT NULL THEN 1
		     WHEN i.current_version <= i.baseline_version THEN 2
		     ELSE 3 END AS status_rank
	  FROM vault_secret_index i
	  LEFT JOIN vault_managed_versions mv
	    ON mv.vault_id = i.vault_id AND mv.mount = i.mount AND mv.path = i.path AND mv.version = i.current_version
	  LEFT JOIN change_requests wcr ON wcr.id = mv.cr_id
	  LEFT JOIN principals mk ON mk.id = wcr.maker_principal_id
	  LEFT JOIN principals ck ON ck.id = wcr.checker_principal_id
	  LEFT JOIN change_requests o
	    ON o.vault_id = i.vault_id AND o.mount = i.mount AND o.path = i.path
	   AND o.status IN ` + openStatusSQL + `
	  LEFT JOIN findings d
	    ON d.source = 'vault-drift' AND d.status = 'open' AND d.cluster_id = $2 AND d.control_id = $3
	   AND d.resource_ref = i.mount || i.path
	 WHERE i.vault_id = $1 AND ($4 = '' OR i.mount = $4)`

// listItem is one item as the query returns it, before names and status.
type listItem struct {
	Mount     string     `json:"mount"`
	Path      string     `json:"path"`
	Keys      int        `json:"keys"`
	Version   int        `json:"version"`
	ChangedAt *time.Time `json:"changed_at"`
	Kind      string     `json:"kind"`
	WriteCR   *uuid.UUID `json:"write_cr"`
	MkDisplay string     `json:"mk_display"`
	MkUPN     string     `json:"mk_upn"`
	MkSubject string     `json:"mk_subject"`
	CkDisplay string     `json:"ck_display"`
	CkUPN     string     `json:"ck_upn"`
	CkSubject string     `json:"ck_subject"`
	OpenID    *uuid.UUID `json:"open_id"`
	Status    string     `json:"status"`
}

// ListSecrets returns one page of the vault's secrets. One query serves the
// page: total, counts, folders and the page's items, so a page past the end
// still carries the total. One folder past maxFolders is read to tell
// whether folders was cut. counts and folders cover the vault, or q.Mount,
// and ignore every other filter. Every user value is a bound parameter;
// only whitelisted sort expressions are spliced into the SQL.
func (s *Service) ListSecrets(ctx context.Context, vaultID, clusterID uuid.UUID, q SecretsQuery) (SecretsPage, error) {
	sortExpr, ok := secretsSort[q.Sort]
	if !ok {
		return SecretsPage{}, fmt.Errorf("unknown sort %q", q.Sort)
	}
	dir := "DESC"
	if q.Order == "asc" {
		dir = "ASC"
	}
	order := fmt.Sprintf(sortExpr, dir) + secretsTieBreak

	args := []any{vaultID, clusterID, DriftControlID(vaultID), q.Mount,
		s.now().Add(-notChangedFor), q.PerPage, (q.Page - 1) * q.PerPage}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	where := "true"
	if q.Q != "" {
		p := arg(likeEscape(q.Q))
		where += fmt.Sprintf(` AND ((mount || path) ILIKE '%%' || %[1]s || '%%' ESCAPE '\'
			OR EXISTS (SELECT 1 FROM unnest(keys) k WHERE k ILIKE '%%' || %[1]s || '%%' ESCAPE '\'))`, p)
	}
	if q.Folder != "" {
		// A path prefix: case-sensitive, as Vault paths are.
		where += fmt.Sprintf(` AND path LIKE %s || '%%' ESCAPE '\'`, arg(likeEscape(q.Folder)))
	}
	switch q.Status {
	case StatusWaiting:
		where += ` AND open_id IS NOT NULL`
	case StatusDrift:
		where += ` AND drift`
	case StatusNeverChanged:
		where += ` AND never_changed`
	}
	if q.ChangedAfter != nil {
		where += fmt.Sprintf(` AND updated_time >= %s`, arg(*q.ChangedAfter))
	}
	if q.ChangedBefore != nil {
		where += fmt.Sprintf(` AND updated_time < %s`, arg(*q.ChangedBefore))
	}

	sql := `WITH base AS (` + secretsBase + `),
	filtered AS (SELECT b.*, count(*) OVER () AS total FROM base b WHERE ` + where + `),
	pg AS (SELECT * FROM filtered ORDER BY ` + order + ` LIMIT $6 OFFSET $7)
	SELECT COALESCE((SELECT total FROM filtered LIMIT 1), 0),
		(SELECT count(*) FROM base WHERE open_id IS NOT NULL),
		(SELECT count(*) FROM base WHERE drift),
		(SELECT count(*) FROM base WHERE updated_time < $5),
		COALESCE((SELECT array_agg(f ORDER BY f) FROM (
			SELECT DISTINCT (array_to_string(s.parts[1:n], '/') || '/') COLLATE "C" AS f
			  FROM (SELECT string_to_array(path, '/') AS parts FROM base) s,
			       generate_series(1, cardinality(s.parts) - 1) n
			 ORDER BY f LIMIT ` + fmt.Sprint(maxFolders+1) + `) fs), '{}'),
		COALESCE((SELECT json_agg(json_build_object(
			'mount', mount, 'path', path, 'keys', nkeys, 'version', current_version, 'changed_at', updated_time,
			'kind', kind, 'write_cr', write_cr,
			'mk_display', mk_display, 'mk_upn', mk_upn, 'mk_subject', mk_subject,
			'ck_display', ck_display, 'ck_upn', ck_upn, 'ck_subject', ck_subject,
			'open_id', open_id, 'status', ` + secretsStatusSQL + `) ORDER BY ` + order + `) FROM pg), '[]')`

	out := SecretsPage{Page: q.Page, PerPage: q.PerPage, Items: []SecretRow{}}
	var waiting, drift, old int
	var items []byte
	if err := s.DB.QueryRow(ctx, sql, args...).Scan(&out.Total, &waiting, &drift, &old, &out.Folders, &items); err != nil {
		return SecretsPage{}, err
	}
	out.Counts = map[string]int{"waiting": waiting, "drift": drift, "not_changed_180d": old}
	if out.Folders == nil {
		out.Folders = []string{}
	}
	if len(out.Folders) > maxFolders {
		out.Folders, out.FoldersTruncated = out.Folders[:maxFolders], true
	}
	var raw []listItem
	if err := json.Unmarshal(items, &raw); err != nil {
		return SecretsPage{}, err
	}
	for _, it := range raw {
		row := SecretRow{Mount: it.Mount, Path: it.Path, Keys: it.Keys, Version: it.Version,
			WrittenBy: Writer{Kind: it.Kind}, Status: it.Status, OpenRequestID: it.OpenID}
		if it.ChangedAt != nil {
			t := it.ChangedAt.UTC()
			row.ChangedAt = &t
		}
		if it.Kind == WriterOlympos {
			row.WrittenBy.RequestID = it.WriteCR
			row.WrittenBy.Maker = writerName(it.MkDisplay, it.MkUPN, it.MkSubject)
			row.WrittenBy.Approver = writerName(it.CkDisplay, it.CkUPN, it.CkSubject)
		}
		out.Items = append(out.Items, row)
	}
	return out, nil
}

// secrets serves GET /vaults/{id}/secrets: a paged, filtered list of the
// vault's secrets (docs/design/vaults-v2.md, the browse screen).
func (a *API) secrets(w http.ResponseWriter, r *http.Request) {
	vr, ok := a.visible(w, r)
	if !ok {
		return
	}
	q, errs := ParseSecretsQuery(r.URL.Query())
	if len(errs) > 0 {
		httpx.FieldErrors(w, "invalid query", errs)
		return
	}
	page, err := a.Svc.ListSecrets(r.Context(), vr.ID, vr.ClusterID, q)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, page)
}
