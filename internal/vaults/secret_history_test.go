//go:build dev

package vaults_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/vaults"
)

// TestSecretHistory: who wrote each key and each version of a secret.
// baseline 1; v2 by request A (replace db_password, create api_key); v3
// outside Olympos; v4 by request B (delete legacy), later soft-deleted; an
// open request C on the path.
func TestSecretHistory(t *testing.T) {
	e := listEnv(t)
	f := seedList(t, e)
	v := f.prod.vaultID
	maker := e.Principal("max", "Member", "vault-maker@env=prod")
	checker := e.Principal("cat", "Member", "vault-approver@env=prod")
	mustExec(t, e, `UPDATE principals SET display_name_snapshot = 'Max Maker' WHERE id = $1`, maker.ID)
	mustExec(t, e, `UPDATE principals SET display_name_snapshot = '', upn_snapshot = 'cat@contoso.com' WHERE id = $1`, checker.ID)

	const path = "team/app"
	mustExec(t, e, `INSERT INTO vault_secret_index (vault_id, mount, path, keys, current_version, baseline_version, updated_time, versions)
		VALUES ($1, 'secret/', $2, '{api_key,db_password,region}', 4, 1, '2026-12-10T09:00:00Z', $3)`, v, path,
		`[{"version":1,"created_time":"2026-01-01T09:00:00Z","deletion_time":"","destroyed":false},
		  {"version":2,"created_time":"2026-02-01T09:00:00Z","deletion_time":"","destroyed":false},
		  {"version":3,"created_time":"2026-03-01T09:00:00Z","deletion_time":"","destroyed":false},
		  {"version":4,"created_time":"2026-12-10T09:00:00Z","deletion_time":"2026-12-11T09:00:00Z","destroyed":false}]`)
	item := func(cr uuid.UUID, key, op string) {
		// A value and a fingerprint the endpoint must never return.
		mustExec(t, e, `INSERT INTO change_items (cr_id, mount, path, key, op, sealed_value, hmac_fingerprint)
			VALUES ($1, 'secret/', $2, $3, $4, '\xdeadbeef', 'hm:fingerprint-canary')`, cr, path, key, op)
	}
	a := insertCR(t, e, v, maker.ID, &checker.ID, "applied", "secret/", path)
	item(a, "db_password", "replace")
	item(a, "api_key", "create")
	b := insertCR(t, e, v, maker.ID, &checker.ID, "applied", "secret/", path)
	item(b, "legacy", "delete")
	// A destroy_history item of B is not a key change.
	mustExec(t, e, `INSERT INTO change_items (cr_id, mount, path, op, versions) VALUES ($1, 'secret/', $2, 'destroy_history', '{1}')`, b, path)
	for ver, cr := range map[int]uuid.UUID{2: a, 4: b} {
		mustExec(t, e, `INSERT INTO vault_managed_versions (vault_id, mount, path, version, cr_id) VALUES ($1, 'secret/', $2, $3, $4)`, v, path, ver, cr)
	}
	c := insertCR(t, e, v, maker.ID, nil, "pending", "secret/", path)
	item(c, "region", "replace")
	// A legacy open request (NULL path) with an item on this path is not counted.
	legacy := insertCR(t, e, v, maker.ID, nil, "pending", "", "")
	mustExec(t, e, `UPDATE change_requests SET mount = NULL, path = NULL WHERE id = $1`, legacy)
	item(legacy, "region", "replace")

	url := "/api/v1/vaults/" + v.String() + "/secrets/" + path + "?mount=secret/"
	get := func() (vaults.SecretDetail, string) {
		t.Helper()
		code, body := f.viewer.Raw("GET", url, nil)
		if code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", url, code, body)
		}
		var d vaults.SecretDetail
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			t.Fatalf("decode: %v\n%s", err, body)
		}
		return d, body
	}
	d, body := get()
	if strings.Contains(body, "hm:") || strings.Contains(body, "fingerprint") || strings.Contains(body, "deadbeef") {
		t.Fatalf("secret detail leaks a value or fingerprint: %s", body)
	}

	if d.Environment.Label != "Production" || d.BaselineVersion != 1 || !strings.Contains(body, `"baseline_version":1`) {
		t.Fatalf("environment %+v, baseline_version %d", d.Environment, d.BaselineVersion)
	}
	if d.OpenRequestID == nil || *d.OpenRequestID != c || d.PendingChangeRequests != 1 {
		t.Fatalf("open request: %v, pending %d (want %s, 1)", d.OpenRequestID, d.PendingChangeRequests, c)
	}
	if d.WrittenBy.Kind != vaults.WriterOlympos || d.WrittenBy.RequestID == nil || *d.WrittenBy.RequestID != b ||
		d.WrittenBy.Maker != "Max Maker" || d.WrittenBy.Approver != "cat@contoso.com" {
		t.Fatalf("written_by of current version: %+v", d.WrittenBy)
	}

	// key_info: one per key of the index, in the same order; legacy is not
	// in the index keys, so it is absent.
	if len(d.KeyInfo) != len(d.Keys) {
		t.Fatalf("key_info %+v for keys %v", d.KeyInfo, d.Keys)
	}
	info := map[string]vaults.KeyInfo{}
	for i, k := range d.KeyInfo {
		if k.Key != d.Keys[i] {
			t.Fatalf("key_info[%d] = %q, keys[%d] = %q", i, k.Key, i, d.Keys[i])
		}
		info[k.Key] = k
	}
	if _, ok := info["legacy"]; ok {
		t.Fatalf("legacy in key_info: %+v", d.KeyInfo)
	}
	db := info["db_password"]
	if db.Version == nil || *db.Version != 2 || db.RequestID == nil || *db.RequestID != a || db.Source != "olympos" ||
		db.ChangedAt == nil || db.ChangedAt.Format("2006-01-02") != "2026-02-01" {
		t.Fatalf("db_password: %+v", db)
	}
	if k := info["api_key"]; k.Version == nil || *k.Version != 2 || k.Source != "olympos" {
		t.Fatalf("api_key: %+v", k)
	}
	// region was never written by Olympos, and v3 was written outside it.
	if k := info["region"]; k.Source != "unknown" || k.Version != nil || k.RequestID != nil || k.ChangedAt != nil {
		t.Fatalf("region: %+v", k)
	}

	// versions
	if len(d.Versions) != 4 {
		t.Fatalf("versions: %+v", d.Versions)
	}
	changes := func(sv vaults.SecretVersion) string {
		if sv.KeysChanged == nil {
			return "null"
		}
		var out []string
		for _, kc := range *sv.KeysChanged {
			out = append(out, kc.Op+":"+kc.Key)
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	for _, tc := range []struct {
		version int
		kind    string
		cr      *uuid.UUID
		changes string
		state   string
	}{
		{1, vaults.WriterImported, nil, "null", "kept"},
		{2, vaults.WriterOlympos, &a, "[create:api_key,replace:db_password]", "kept"},
		{3, vaults.WriterOutside, nil, "null", "kept"},
		{4, vaults.WriterOlympos, &b, "[delete:legacy]", "soft_deleted"},
	} {
		sv := d.Versions[tc.version-1]
		if sv.Version != tc.version || sv.WrittenBy.Kind != tc.kind || changes(sv) != tc.changes || sv.State != tc.state {
			t.Fatalf("v%d: %+v, keys_changed %s (want %s %s %s)", tc.version, sv, changes(sv), tc.kind, tc.changes, tc.state)
		}
		if (tc.cr == nil) != (sv.WrittenBy.RequestID == nil) || (tc.cr != nil && *tc.cr != *sv.WrittenBy.RequestID) {
			t.Fatalf("v%d request: %v (want %v)", tc.version, sv.WrittenBy.RequestID, tc.cr)
		}
		if sv.ByOlympos != (tc.kind == vaults.WriterOlympos) {
			t.Fatalf("v%d by_olympos: %v", tc.version, sv.ByOlympos)
		}
		if tc.kind == vaults.WriterOlympos && (sv.WrittenBy.Maker != "Max Maker" || sv.WrittenBy.Approver != "cat@contoso.com") {
			t.Fatalf("v%d names: %+v", tc.version, sv.WrittenBy)
		}
	}
	if !strings.Contains(body, `"keys_changed":null`) {
		t.Fatalf("keys_changed of an outside version is not null: %s", body)
	}

	// Without the outside write (v3 written by Olympos too), every version
	// above the baseline is Olympos-managed: the untouched key was imported.
	dd := insertCR(t, e, v, maker.ID, &checker.ID, "applied", "secret/", path)
	item(dd, "api_key", "replace")
	mustExec(t, e, `INSERT INTO vault_managed_versions (vault_id, mount, path, version, cr_id) VALUES ($1, 'secret/', $2, 3, $3)`, v, path, dd)
	d, _ = get()
	for _, k := range d.KeyInfo {
		switch k.Key {
		case "region":
			if k.Source != "imported" || k.Version != nil {
				t.Fatalf("region without v3 outside: %+v", k)
			}
		case "api_key":
			if k.Version == nil || *k.Version != 3 || *k.RequestID != dd {
				t.Fatalf("api_key after v3: %+v", k)
			}
		case "db_password":
			if k.Version == nil || *k.Version != 2 {
				t.Fatalf("db_password after v3: %+v", k)
			}
		}
	}
	if d.Versions[2].WrittenBy.Kind != vaults.WriterOlympos {
		t.Fatalf("v3: %+v", d.Versions[2])
	}
}

// TestSecretKeyDeletedThenRecreatedOutside: a key Olympos deleted and that
// came back outside Olympos is not credited to Olympos's earlier write.
func TestSecretKeyDeletedThenRecreatedOutside(t *testing.T) {
	e := listEnv(t)
	f := seedList(t, e)
	v := f.prod.vaultID
	maker := e.Principal("max", "Member", "vault-maker@env=prod")
	const path = "team/redo"
	mustExec(t, e, `INSERT INTO vault_secret_index (vault_id, mount, path, keys, current_version, baseline_version)
		VALUES ($1, 'secret/', $2, '{token}', 4, 1)`, v, path)
	for ver, op := range map[int]string{2: "create", 3: "delete"} {
		cr := insertCR(t, e, v, maker.ID, nil, "applied", "secret/", path)
		mustExec(t, e, `INSERT INTO change_items (cr_id, mount, path, key, op) VALUES ($1, 'secret/', $2, 'token', $3)`, cr, path, op)
		mustExec(t, e, `INSERT INTO vault_managed_versions (vault_id, mount, path, version, cr_id) VALUES ($1, 'secret/', $2, $3, $4)`, v, path, ver, cr)
	}
	var d vaults.SecretDetail
	if code := f.viewer.Do("GET", "/api/v1/vaults/"+v.String()+"/secrets/"+path+"?mount=secret/", nil, &d); code != http.StatusOK {
		t.Fatalf("GET: %d", code)
	}
	if len(d.KeyInfo) != 1 || d.KeyInfo[0].Source != "unknown" || d.KeyInfo[0].Version != nil {
		t.Fatalf("token: %+v", d.KeyInfo)
	}
	// Versions missing from the index metadata still say who wrote them.
	if d.WrittenBy.Kind != vaults.WriterOutside || d.OpenRequestID != nil || d.PendingChangeRequests != 0 {
		t.Fatalf("detail: %+v", d)
	}
}

// TestSecretKeysChangedUnknown: a managed version whose request row, or
// whose request's items on the path, are gone has keys_changed null
// ("unknown"), not [].
func TestSecretKeysChangedUnknown(t *testing.T) {
	e := listEnv(t)
	f := seedList(t, e)
	v := f.prod.vaultID
	maker := e.Principal("max", "Member", "vault-maker@env=prod")
	const path = "team/gone"
	mustExec(t, e, `INSERT INTO vault_secret_index (vault_id, mount, path, keys, current_version, baseline_version, versions)
		VALUES ($1, 'secret/', $2, '{token}', 3, 1, $3)`, v, path,
		`[{"version":1,"created_time":"2026-01-01T09:00:00Z"},{"version":2,"created_time":"2026-02-01T09:00:00Z"},
		  {"version":3,"created_time":"2026-03-01T09:00:00Z"}]`)
	// v2: the request row is gone. v3: the request is there, its items are not.
	noItems := insertCR(t, e, v, maker.ID, nil, "applied", "secret/", path)
	for ver, cr := range map[int]uuid.UUID{2: uuid.New(), 3: noItems} {
		mustExec(t, e, `INSERT INTO vault_managed_versions (vault_id, mount, path, version, cr_id) VALUES ($1, 'secret/', $2, $3, $4)`, v, path, ver, cr)
	}
	code, body := f.viewer.Raw("GET", "/api/v1/vaults/"+v.String()+"/secrets/"+path+"?mount=secret/", nil)
	if code != http.StatusOK {
		t.Fatalf("GET: %d %s", code, body)
	}
	var d vaults.SecretDetail
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatal(err)
	}
	for _, sv := range d.Versions[1:] {
		if !sv.ByOlympos || sv.KeysChanged != nil {
			t.Fatalf("v%d: %+v", sv.Version, sv)
		}
	}
	if strings.Contains(body, `"keys_changed":[]`) {
		t.Fatalf("keys_changed [] for unknown changes: %s", body)
	}
}
