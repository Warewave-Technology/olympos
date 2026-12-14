package vaults

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// Writer says who wrote a version of a secret (docs/design/vaults-v2.md):
//   - olympos: the version is in vault_managed_versions; the request's maker
//     and checker are named;
//   - imported: the version existed before Olympos managed the mount
//     (version <= baseline_version);
//   - outside: anything else, written without Olympos.
type Writer struct {
	Kind      string     `json:"kind"` // olympos | imported | outside
	RequestID *uuid.UUID `json:"request_id,omitempty"`
	Maker     string     `json:"maker,omitempty"`
	Approver  string     `json:"approver,omitempty"`
}

// Writer kinds.
const (
	WriterOlympos  = "olympos"
	WriterImported = "imported"
	WriterOutside  = "outside"
)

// writerName names a principal: the display name, else the UPN, else the
// subject. writerSortSQL is the same rule in SQL, for sorting.
func writerName(display, upn, subject string) string {
	for _, s := range []string{display, upn, subject} {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// writerSortSQL is writerName over the principals row aliased p.
func writerSortSQL(p string) string {
	return `COALESCE(NULLIF(btrim(` + p + `.display_name_snapshot), ''), NULLIF(btrim(` + p + `.upn_snapshot), ''), btrim(` + p + `.subject), '')`
}

// KeyInfo is the provenance of one current key of a secret.
type KeyInfo struct {
	Key       string     `json:"key"`
	Version   *int       `json:"version"` // last version Olympos wrote this key in; nil if none
	ChangedAt *time.Time `json:"changed_at"`
	RequestID *uuid.UUID `json:"request_id"`
	Source    string     `json:"source"` // olympos | imported | unknown
}

// KeyChange is one key operation of the request that wrote a version.
type KeyChange struct {
	Op  string `json:"op"` // create | replace | delete
	Key string `json:"key"`
}

// Key sources (KeyInfo.Source).
const (
	KeySourceOlympos  = "olympos"
	KeySourceImported = "imported"
	KeySourceUnknown  = "unknown"
)

// Version states (SecretVersion.State).
const (
	VersionKept        = "kept"
	VersionSoftDeleted = "soft_deleted"
	VersionDestroyed   = "destroyed"
)

// openStatusSQL is the statuses of an open change request: at most one per
// (vault, mount, path), by the partial unique index change_requests_path_open.
const openStatusSQL = `('pending', 'approved', 'applying')`

// managedWrite is a version of one secret that Olympos wrote: its writer
// (request, maker, checker), when the request was applied, and the request's
// key operations on that secret, ordered by key. Changes is nil (unknown)
// when the request, or its items on the secret, are gone.
type managedWrite struct {
	Writer    Writer
	AppliedAt *time.Time
	Changes   []KeyChange
}

// managedWritesSQL lists the versions of one secret ($1 vault, $2 mount,
// $3 path) that Olympos wrote, with the names of the request's maker and
// checker and its key operations on the same mount and path. It reads key
// names and ops only: never change_items.sealed_value or hmac_fingerprint.
// The request is a LEFT JOIN: a managed version whose request is gone still
// counts as written by Olympos; its key operations are then NULL (unknown).
var managedWritesSQL = `SELECT mv.version, mv.cr_id, cr.applied_at,
		COALESCE(mk.display_name_snapshot, ''), COALESCE(mk.upn_snapshot, ''), COALESCE(mk.subject, ''),
		COALESCE(ck.display_name_snapshot, ''), COALESCE(ck.upn_snapshot, ''), COALESCE(ck.subject, ''),
		(SELECT json_agg(json_build_object('op', ci.op, 'key', ci.key) ORDER BY ci.key COLLATE "C", ci.op)
		            FROM change_items ci
		           WHERE ci.cr_id = mv.cr_id AND ci.mount = mv.mount AND ci.path = mv.path
		             AND ci.op <> 'destroy_history' AND ci.key IS NOT NULL)
	  FROM vault_managed_versions mv
	  LEFT JOIN change_requests cr ON cr.id = mv.cr_id
	  LEFT JOIN principals mk ON mk.id = cr.maker_principal_id
	  LEFT JOIN principals ck ON ck.id = cr.checker_principal_id
	 WHERE mv.vault_id = $1 AND mv.mount = $2 AND mv.path = $3`

// managedWrites returns the versions of one secret that Olympos wrote, by
// version. One query serves every version and every key.
func managedWrites(ctx context.Context, q store.Querier, vaultID uuid.UUID, mount, path string) (map[int]managedWrite, error) {
	rows, err := q.Query(ctx, managedWritesSQL, vaultID, mount, path)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]managedWrite{}
	for rows.Next() {
		var (
			version                      int
			cr                           uuid.UUID
			w                            managedWrite
			mkD, mkU, mkS, ckD, ckU, ckS string
			changes                      []byte
		)
		if err := rows.Scan(&version, &cr, &w.AppliedAt, &mkD, &mkU, &mkS, &ckD, &ckU, &ckS, &changes); err != nil {
			return nil, err
		}
		w.Writer = Writer{Kind: WriterOlympos, RequestID: &cr, Maker: writerName(mkD, mkU, mkS), Approver: writerName(ckD, ckU, ckS)}
		if changes != nil {
			if err := json.Unmarshal(changes, &w.Changes); err != nil {
				return nil, err
			}
		}
		out[version] = w
	}
	return out, rows.Err()
}

// openRequest returns the number of open change requests on one secret path
// and the id of the open one (the oldest, should the lock ever allow two).
// Legacy requests with a NULL path are not counted.
func openRequest(ctx context.Context, q store.Querier, vaultID uuid.UUID, mount, path string) (int, *uuid.UUID, error) {
	var n int
	var id *uuid.UUID
	err := q.QueryRow(ctx, `SELECT count(*), (array_agg(id ORDER BY created_at, id))[1] FROM change_requests
		WHERE vault_id = $1 AND mount = $2 AND path = $3 AND status IN `+openStatusSQL, vaultID, mount, path).Scan(&n, &id)
	return n, id, err
}

// writerOf says who wrote a version: Olympos when it is a managed write,
// imported at or below the baseline, else outside.
func writerOf(version, baseline int, writes map[int]managedWrite) Writer {
	if w, ok := writes[version]; ok {
		return w.Writer
	}
	if version <= baseline {
		return Writer{Kind: WriterImported}
	}
	return Writer{Kind: WriterOutside}
}

// versionState is kept, soft_deleted or destroyed.
func versionState(v VersionInfo) string {
	switch {
	case v.Destroyed:
		return VersionDestroyed
	case v.DeletionTime != "":
		return VersionSoftDeleted
	}
	return VersionKept
}

// secretVersions is the versions table: each version with its state, writer
// and, for a version Olympos wrote, the keys its request changed.
func secretVersions(vs []VersionInfo, baseline int, writes map[int]managedWrite) []SecretVersion {
	out := make([]SecretVersion, 0, len(vs))
	for _, v := range vs {
		sv := SecretVersion{Version: v.Version, CreatedTime: v.CreatedTime, DeletionTime: v.DeletionTime, Destroyed: v.Destroyed,
			State: versionState(v), WrittenBy: writerOf(v.Version, baseline, writes)}
		if w, ok := writes[v.Version]; ok {
			sv.ByOlympos = true
			if w.Changes != nil {
				changes := append([]KeyChange{}, w.Changes...)
				sv.KeysChanged = &changes
			}
		}
		out = append(out, sv)
	}
	return out
}

// keyInfo is the keys table: for each current key, in order, the last
// version up to current Olympos wrote it in (create or replace; a later
// delete by Olympos clears it) and its source. A managed version above
// current (the index lags an approval) is ignored, as in managedAbove.
//   - olympos: an applied request wrote the key;
//   - imported: else, when every version above the baseline is
//     Olympos-managed, so the key came with the baseline;
//   - unknown: else.
//
// changed_at is the written version's created_time from Vault, else the
// request's applied_at.
func keyInfo(keys []string, current, baseline int, vs []VersionInfo, writes map[int]managedWrite) []KeyInfo {
	versions := make([]int, 0, len(writes))
	managedAbove := 0
	for v := range writes {
		if v > current {
			continue
		}
		versions = append(versions, v)
		if v > baseline {
			managedAbove++
		}
	}
	sort.Ints(versions)
	last := map[string]int{}
	for _, v := range versions {
		for _, c := range writes[v].Changes {
			switch c.Op {
			case "create", "replace":
				last[c.Key] = v
			case "delete":
				delete(last, c.Key)
			}
		}
	}
	created := map[int]string{}
	for _, v := range vs {
		created[v.Version] = v.CreatedTime
	}
	fallback := KeySourceUnknown
	if current <= baseline || managedAbove == current-baseline {
		fallback = KeySourceImported
	}
	out := make([]KeyInfo, 0, len(keys))
	for _, k := range keys {
		ki := KeyInfo{Key: k, Source: fallback}
		if v, ok := last[k]; ok {
			w := writes[v]
			ki.Version, ki.RequestID, ki.Source = &v, w.Writer.RequestID, KeySourceOlympos
			if t, err := time.Parse(time.RFC3339Nano, created[v]); err == nil {
				t = t.UTC()
				ki.ChangedAt = &t
			} else if w.AppliedAt != nil {
				t := w.AppliedAt.UTC()
				ki.ChangedAt = &t
			}
		}
		out = append(out, ki)
	}
	return out
}
