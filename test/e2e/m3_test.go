//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

func vaultRootToken(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(work(), "vault-init.json"))
	if err != nil {
		t.Skipf("lab vault not initialized: %v", err)
	}
	var v struct {
		RootToken string `json:"root_token"`
	}
	_ = json.Unmarshal(b, &v)
	noteSecret(v.RootToken)
	return v.RootToken
}

// vaultCLI runs the vault CLI inside the lab Vault pod with the root token
// (the test plays the out-of-band admin; Olympos never gets this token twice).
func vaultCLI(t *testing.T, root string, args ...string) string {
	t.Helper()
	noteSecret(root)
	return run(t, "kubectl", append([]string{"-n", "lab", "exec", "deploy/vault", "--", "env", "VAULT_TOKEN=" + root, "vault"}, args...)...)
}

// grantedUser signs a person in once (creating the principal), grants roles
// as admin and returns a session for them.
func grantedUser(t *testing.T, admin *client, name string, roles ...string) *client {
	t.Helper()
	oid := uuid.NewSHA1(uuid.NameSpaceOID, []byte("olympos-e2e-"+name)).String()
	// The first dev-login is denied (no grants yet) but creates the principal.
	if r, err := http.Get(baseURL() + "/auth/dev-login?oid=" + oid + "&name=" + name); err == nil {
		r.Body.Close()
	}
	code, raw := admin.do("POST", "/grants", map[string]any{"object_id": oid, "roles": roles, "scope": "env=lab"}, nil)
	if code != 201 && !strings.Contains(raw, "already") {
		// Re-runs: the grant may already exist (duplicate grants are harmless).
		if code != 201 {
			t.Logf("grant %s: %d %s", name, code, raw)
		}
	}
	return login(t, oid, name)
}

// TestM3VaultMakerChecker configures the lab Vault (TLS verified against the
// lab CA), browses keys, runs a change request through maker/checker, detects
// drift and takes a raft snapshot backup.
func TestM3VaultMakerChecker(t *testing.T) {
	if labClusterID == "" {
		t.Skip("needs TestM1EnrollInventoryDiscovery")
	}
	root := vaultRootToken(t)
	admin := login(t, devAdminOID, "Lab Admin")

	var vs struct {
		Items []struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			Status   string `json:"status"`
			Target   struct {
				Service string `json:"service"`
			} `json:"target"`
		} `json:"items"`
	}
	vaultID := ""
	eventually(t, time.Minute, "lab vault listed", func() (bool, string) {
		admin.must("GET", "/vaults", nil, &vs, 200)
		for _, v := range vs.Items {
			if v.Target.Service == "vault" && v.Provider == "hashicorp" {
				vaultID = v.ID
				return true, v.Status
			}
		}
		return false, fmt.Sprintf("%+v", vs.Items)
	})

	// A secret that exists before Olympos manages the mount (baseline, not drift).
	path := "app/orders-" + uuid.NewString()[:8]
	vaultCLI(t, root, "kv", "put", "secret/"+path, "password=CANARY-old-value", "user=orders")

	var insp struct {
		Version string `json:"version"`
		Mounts  []struct {
			Path    string `json:"path"`
			Version int    `json:"version"`
		} `json:"mounts"`
	}
	admin.must("POST", "/vaults/"+vaultID+"/inspect", map[string]any{"root_token": root}, &insp, 200)
	kv := map[string]int{}
	for _, m := range insp.Mounts {
		kv[m.Path] = m.Version
	}
	if kv["secret/"] != 2 || kv["legacy/"] != 1 {
		t.Fatalf("mounts: %+v", insp.Mounts)
	}
	code, raw := admin.do("POST", "/vaults/"+vaultID+"/configure", map[string]any{"root_token": root, "mounts": []string{"secret/"}}, nil)
	if code != 200 {
		t.Fatalf("configure: %d %s", code, raw)
	}
	pol := vaultCLI(t, root, "policy", "read", "olympos")
	if strings.Contains(pol, `"secret/data/*"`) && strings.Contains(strings.SplitN(pol[strings.Index(pol, `"secret/data/*"`):], "}", 2)[0], "read") {
		t.Fatalf("olympos policy grants read on data:\n%s", pol)
	}

	admin.must("POST", "/vaults/"+vaultID+"/refresh", nil, nil, 202)
	var sec struct {
		Keys           []string `json:"keys"`
		CurrentVersion int      `json:"current_version"`
	}
	eventually(t, time.Minute, "secret indexed", func() (bool, string) {
		code, raw := admin.do("GET", "/vaults/"+vaultID+"/secrets/"+path+"?mount=secret/", nil, &sec)
		return code == 200 && len(sec.Keys) == 2, raw
	})
	if _, raw := admin.do("GET", "/vaults/"+vaultID+"/secrets/"+path+"?mount=secret/", nil, nil); strings.Contains(raw, "CANARY") {
		t.Fatal("secret value returned by the API")
	}

	maker := grantedUser(t, admin, "maker", "vault-maker")
	checker := grantedUser(t, admin, "checker", "vault-approver")

	var cr struct {
		ID                    string `json:"id"`
		Status                string `json:"status"`
		CanApprove            bool   `json:"can_approve"`
		ApproveDisabledReason string `json:"approve_disabled_reason"`
		Items                 []struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"items"`
	}
	maker.must("POST", "/change-requests", map[string]any{
		// The lab cluster is env=lab (not production): the confirmation is
		// not required, and it is not stored.
		"vault_id": vaultID, "justification": "Rotate orders DB password (e2e)", "production_confirmed": true,
		"items": []map[string]any{{"mount": "secret/", "path": path, "key": "password", "op": "replace",
			"value": "CANARY-new-value", "base_version": sec.CurrentVersion}},
	}, &cr, 201)
	maker.must("GET", "/change-requests/"+cr.ID, nil, &cr, 200)
	if cr.CanApprove || cr.ApproveDisabledReason == "" {
		t.Fatalf("maker can approve own request: %+v", cr)
	}
	if code, _ := maker.do("POST", "/change-requests/"+cr.ID+"/approve", map[string]any{"comment": "self"}, nil); code != 403 {
		t.Fatalf("maker self-approve: %d", code)
	}
	_, raw = checker.do("GET", "/change-requests/"+cr.ID, nil, nil)
	if strings.Contains(raw, "CANARY") || !strings.Contains(raw, "hm:") {
		t.Fatalf("checker view must show a fingerprint and never the value: %s", raw)
	}
	checker.must("POST", "/change-requests/"+cr.ID+"/approve", map[string]any{"comment": "LGTM"}, &cr, 200)
	if cr.Status != "applied" {
		t.Fatalf("change request status %s", cr.Status)
	}
	got := vaultCLI(t, root, "kv", "get", "-format=json", "secret/"+path)
	if !strings.Contains(got, "CANARY-new-value") || !strings.Contains(got, `"user": "orders"`) {
		t.Fatalf("vault after apply: %s", got)
	}

	// Out-of-band write → drift finding.
	vaultCLI(t, root, "kv", "patch", "secret/"+path, "user=someone-else")
	admin.must("POST", "/vaults/"+vaultID+"/refresh", nil, nil, 202)
	eventually(t, 2*time.Minute, "vault-drift finding", func() (bool, string) {
		var fs struct{ Items []map[string]any }
		admin.must("GET", "/findings?source=vault-drift&status=open", nil, &fs, 200)
		for _, f := range fs.Items {
			if strings.Contains(fmt.Sprint(f["resource_ref"]), path) {
				return true, ""
			}
		}
		return false, fmt.Sprint(len(fs.Items))
	})

	// Raft snapshot backup via the Olympos AppRole.
	var dests struct {
		Items []map[string]any `json:"items"`
	}
	admin.must("GET", "/destinations", nil, &dests, 200)
	destID := ""
	for _, d := range dests.Items {
		if d["name"] == "lab-azurite" {
			destID = d["id"].(string)
		}
	}
	if destID == "" {
		t.Skip("destination from TestM2 missing")
	}
	vt := labTarget(t, admin, "vault")
	var jobs struct{ Items []backup.Job }
	admin.must("GET", "/backup/jobs", nil, &jobs, 200)
	jobID := ""
	for _, j := range jobs.Items {
		if j.Target.ID == vt.ID {
			jobID = j.ID.String()
		}
	}
	if jobID == "" {
		var j backup.Job
		admin.must("POST", "/backup/jobs", map[string]any{"target_id": vt.ID, "destination_id": destID,
			"cron": "0 4 * * *", "timezone": "UTC", "enabled": true}, &j, 201)
		jobID = j.ID.String()
	}
	snap := runAndWait(t, admin, jobID, "manual")
	if !strings.HasSuffix(snap.BlobPath, ".snap") || snap.Bytes < 1000 {
		t.Fatalf("snapshot run: %+v", snap)
	}

	logs := run(t, "kubectl", "-n", "olympos", "logs", "deploy/olympos", "--tail=-1")
	for _, s := range []string{root, "CANARY-new-value", "CANARY-old-value"} {
		if strings.Contains(logs, s) {
			t.Fatal("vault secret material in server logs")
		}
	}
}

// TestM3OpenBaoOverTLS: OpenBao (raft, TLS from the lab CA) is inspected
// through the tunnel like HashiCorp Vault.
func TestM3OpenBaoOverTLS(t *testing.T) {
	if labClusterID == "" {
		t.Skip("needs TestM1EnrollInventoryDiscovery")
	}
	b, err := os.ReadFile(filepath.Join(work(), "openbao-init.json"))
	if err != nil {
		t.Skipf("lab openbao not initialized: %v", err)
	}
	var init struct {
		RootToken string `json:"root_token"`
	}
	_ = json.Unmarshal(b, &init)
	admin := login(t, devAdminOID, "Lab Admin")
	var vs struct {
		Items []struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
		} `json:"items"`
	}
	admin.must("GET", "/vaults", nil, &vs, 200)
	id := ""
	for _, v := range vs.Items {
		if v.Provider == "openbao" {
			id = v.ID
		}
	}
	if id == "" {
		t.Fatal("openbao not listed")
	}
	var insp struct {
		Version string `json:"version"`
		Mounts  []struct {
			Path    string `json:"path"`
			Version int    `json:"version"`
		} `json:"mounts"`
	}
	admin.must("POST", "/vaults/"+id+"/inspect", map[string]any{"root_token": init.RootToken}, &insp, 200)
	found := false
	for _, m := range insp.Mounts {
		found = found || (m.Path == "secret/" && m.Version == 2)
	}
	if !found || insp.Version == "" {
		t.Fatalf("openbao inspect: %+v", insp)
	}
	// The vault target is a backup candidate even when the vault is configured.
	var ts struct {
		Items []struct {
			Service string `json:"service"`
			Engine  string `json:"engine"`
			Status  string `json:"status"`
		} `json:"items"`
	}
	admin.must("GET", "/targets?engine=vault", nil, &ts, 200)
	svcs := map[string]string{}
	for _, x := range ts.Items {
		svcs[x.Service] = x.Status
	}
	if _, ok := svcs["openbao"]; !ok {
		t.Fatalf("openbao not a vault backup target: %+v", ts.Items)
	}
}

// kvMeta reads a secret's KV v2 metadata straight from the lab Vault: the
// current version and the version numbers it holds.
func kvMeta(t *testing.T, root, ref string) (current int, versions []int) {
	t.Helper()
	out := vaultCLI(t, root, "kv", "metadata", "get", "-format=json", ref)
	var m struct {
		Data struct {
			CurrentVersion int                        `json:"current_version"`
			Versions       map[string]json.RawMessage `json:"versions"`
		} `json:"data"`
	}
	i := strings.Index(out, "{")
	if i == -1 {
		t.Fatalf("kv metadata %s: no JSON in the output", ref) // the output is not printed: it may carry a token
	}
	if err := json.Unmarshal([]byte(out[i:]), &m); err != nil {
		t.Fatalf("kv metadata %s: %v", ref, err)
	}
	for k := range m.Data.Versions {
		var n int
		if _, err := fmt.Sscan(k, &n); err == nil {
			versions = append(versions, n)
		}
	}
	return m.Data.CurrentVersion, versions
}

// kvData reads a secret's current key/value pairs from the lab Vault (lab
// values only; the test compares them, never logs them).
func kvData(t *testing.T, root, ref string) map[string]string {
	t.Helper()
	out := vaultCLI(t, root, "kv", "get", "-format=json", ref)
	var d struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	i := strings.Index(out, "{")
	if i == -1 {
		t.Fatalf("kv get %s: no JSON in the output", ref) // the output is not printed: it holds lab values
	}
	if err := json.Unmarshal([]byte(out[i:]), &d); err != nil {
		t.Fatalf("kv get %s: %v", ref, err)
	}
	return d.Data.Data
}

// TestM3VaultsV2: the Vaults v2 rules in the lab (#203). One request writes
// one version, an open request locks its path, a base that moved fails the
// approval without a write, and a cluster without an env label is treated as
// production. Builds on TestM3VaultMakerChecker (secret/ managed).
func TestM3VaultsV2(t *testing.T) {
	if labClusterID == "" {
		t.Skip("needs TestM1EnrollInventoryDiscovery")
	}
	root := vaultRootToken(t)
	admin := login(t, devAdminOID, "Lab Admin")
	var vs struct {
		Items []struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			Status   string `json:"status"`
			Target   struct {
				Service string `json:"service"`
			} `json:"target"`
		} `json:"items"`
	}
	admin.must("GET", "/vaults", nil, &vs, 200)
	vaultID := ""
	for _, v := range vs.Items {
		if v.Target.Service == "vault" && v.Provider == "hashicorp" {
			if v.Status != "configured" {
				t.Skipf("lab vault is %s; needs TestM3VaultMakerChecker", v.Status)
			}
			vaultID = v.ID
		}
	}
	if vaultID == "" {
		t.Skip("lab vault not listed; needs TestM3VaultMakerChecker")
	}
	maker := grantedUser(t, admin, "maker", "vault-maker")
	checker := grantedUser(t, admin, "checker", "vault-approver")

	type changeRequest struct {
		ID          string `json:"id"`
		Status      string `json:"status"`
		FailureCode string `json:"failure_code"`
		Failure     string `json:"failure"`
		Mount       string `json:"mount"`
		Path        string `json:"path"`
	}
	type refusal struct {
		Code          string `json:"code"`
		OpenRequestID string `json:"open_request_id"`
	}
	item := func(path, key, op, value string, base int) map[string]any {
		return map[string]any{"mount": "secret/", "path": path, "key": key, "op": op, "value": value, "base_version": base}
	}
	request := func(justification string, items ...map[string]any) map[string]any {
		return map[string]any{"vault_id": vaultID, "justification": justification, "items": items}
	}
	// Fresh values on every run, so the reuse check never asks.
	val := func(name string) string { return "lab-" + name + "-" + uuid.NewString()[:8] }

	// 1 and 2: two keys in one request, the path locked while it is open,
	// one new version after the approval.
	const payments = "shop/payments"
	var paymentsCR changeRequest
	var base int
	newPassword, newKey := val("db-password"), val("api-key")
	t.Run("two keys, one request", func(t *testing.T) {
		maker, admin := maker.in(t), admin.in(t)
		// A request left open by an earlier, failed run would lock the path.
		var open struct{ Items []changeRequest }
		admin.must("GET", "/change-requests?vault_id="+vaultID+"&status=pending", nil, &open, 200)
		for _, cr := range open.Items {
			if cr.Mount == "secret/" && cr.Path == payments {
				if code, _ := maker.do("POST", "/change-requests/"+cr.ID+"/cancel", nil, nil); code != 200 {
					admin.must("POST", "/change-requests/"+cr.ID+"/reject", map[string]any{"comment": "left open by an earlier e2e run"}, nil, 200)
				}
			}
		}
		// The secret starts with db_password only (written outside Olympos).
		vaultCLI(t, root, "kv", "put", "secret/"+payments, "db_password="+val("seed"))
		base, _ = kvMeta(t, root, "secret/"+payments)
		maker.must("POST", "/change-requests", request("Rotate the payments DB password, add the API key (e2e)",
			item(payments, "db_password", "replace", newPassword, base),
			item(payments, "api_key", "create", newKey, base)), &paymentsCR, 201)
		if paymentsCR.Status != "pending" || paymentsCR.Path != payments {
			t.Fatalf("opened: %+v", paymentsCR)
		}
	})
	t.Run("path_locked", func(t *testing.T) {
		if paymentsCR.ID == "" {
			t.Skip("no open request")
		}
		var rf refusal
		code, raw := maker.in(t).do("POST", "/change-requests", request("A second request on the same secret (e2e)",
			item(payments, "api_key", "create", val("other"), base)), nil)
		_ = json.Unmarshal([]byte(raw), &rf)
		if code != 409 || rf.Code != "path_locked" || rf.OpenRequestID != paymentsCR.ID {
			t.Fatalf("second create: %d %s (want 409 path_locked, open_request_id %s)", code, raw, paymentsCR.ID)
		}
	})
	t.Run("one version", func(t *testing.T) {
		if paymentsCR.ID == "" {
			t.Skip("no open request")
		}
		checker, admin := checker.in(t), admin.in(t)
		var cr changeRequest
		checker.must("POST", "/change-requests/"+paymentsCR.ID+"/approve", map[string]any{"comment": "LGTM"}, &cr, 200)
		if cr.Status != "applied" {
			t.Fatalf("approved: %+v", cr)
		}
		current, versions := kvMeta(t, root, "secret/"+payments)
		newer := 0
		for _, v := range versions {
			if v > base {
				newer++
			}
		}
		if current != base+1 || newer != 1 {
			t.Fatalf("vault: current v%d, %d versions after v%d (want v%d, 1)", current, newer, base, base+1)
		}
		data := kvData(t, root, "secret/"+payments)
		if len(data) != 2 || data["db_password"] != newPassword || data["api_key"] != newKey {
			t.Fatalf("vault holds keys %v, want db_password and api_key with the request's values", keysOf(data))
		}

		type version struct {
			Version   int `json:"version"`
			WrittenBy struct {
				Kind      string `json:"kind"`
				RequestID string `json:"request_id"`
			} `json:"written_by"`
			KeysChanged []struct {
				Op  string `json:"op"`
				Key string `json:"key"`
			} `json:"keys_changed"`
		}
		var sec struct {
			CurrentVersion int       `json:"current_version"`
			Versions       []version `json:"versions"`
		}
		admin.must("POST", "/vaults/"+vaultID+"/refresh", nil, nil, 202)
		var got version
		eventually(t, time.Minute, "v"+fmt.Sprint(base+1)+" in the secret's detail", func() (bool, string) {
			code, raw := admin.do("GET", "/vaults/"+vaultID+"/secrets/"+payments+"?mount=secret/", nil, &sec)
			if code != 200 || sec.CurrentVersion != base+1 {
				return false, fmt.Sprintf("%d current v%d", code, sec.CurrentVersion)
			}
			for _, v := range sec.Versions {
				if v.Version == base+1 {
					got = v
					return true, ""
				}
			}
			return false, raw
		})
		changed := []string{}
		for _, k := range got.KeysChanged {
			changed = append(changed, k.Op+" "+k.Key)
		}
		if got.WrittenBy.Kind != "olympos" || got.WrittenBy.RequestID != paymentsCR.ID ||
			strings.Join(changed, ", ") != "create api_key, replace db_password" {
			t.Fatalf("v%d: written_by %+v, keys_changed %v", base+1, got.WrittenBy, changed)
		}
	})

	// 3: the base moves between the maker's preflight and the approval.
	t.Run("base moved", func(t *testing.T) {
		maker, checker := maker.in(t), checker.in(t)
		path := "shop/moved-" + uuid.NewString()[:8]
		t.Cleanup(func() {
			if out, err := runOK(t, "kubectl", "-n", "lab", "exec", "deploy/vault", "--", "env", "VAULT_TOKEN="+root,
				"vault", "kv", "metadata", "delete", "secret/"+path); err != nil {
				t.Errorf("delete secret/%s: %v %s", path, err, redact(out))
			}
		})
		vaultCLI(t, root, "kv", "put", "secret/"+path, "token="+val("seed"))
		vN, _ := kvMeta(t, root, "secret/"+path)
		body := request("Rotate the token while someone else writes (e2e)", item(path, "token", "replace", val("maker"), vN))
		var pf struct {
			OK     bool `json:"ok"`
			Checks []struct {
				ID string `json:"id"`
				OK bool   `json:"ok"`
			} `json:"checks"`
		}
		maker.must("POST", "/change-requests/preflight", body, &pf, 200)
		if !pf.OK {
			t.Fatalf("preflight at v%d: %+v", vN, pf)
		}
		var cr changeRequest
		maker.must("POST", "/change-requests", body, &cr, 201)

		// Someone writes vN+1 straight through the Vault API.
		outside := val("outside")
		vaultCLI(t, root, "kv", "patch", "secret/"+path, "token="+outside)
		checker.must("POST", "/change-requests/"+cr.ID+"/approve", map[string]any{"comment": "LGTM"}, &cr, 200)
		if cr.Status != "failed" || cr.FailureCode != "conflict" {
			t.Fatalf("approve after the base moved: status %s, failure_code %q (%s)", cr.Status, cr.FailureCode, cr.Failure)
		}
		current, versions := kvMeta(t, root, "secret/"+path)
		if current != vN+1 || len(versions) != vN+1 || kvData(t, root, "secret/"+path)["token"] != outside {
			t.Fatalf("vault after the failed approval: current v%d, %d versions (want v%d with the outside write)", current, len(versions), vN+1)
		}
	})

	// 4: a cluster without an env label is treated as production.
	t.Run("production confirmation", func(t *testing.T) {
		admin, maker := admin.in(t), maker.in(t)
		var c struct {
			Labels map[string]string `json:"labels"`
		}
		admin.must("GET", "/clusters/"+labClusterID, nil, &c, 200)
		if c.Labels["env"] != "lab" {
			t.Fatalf("lab cluster labels %v, want env=lab", c.Labels)
		}
		// The maker's grants are scoped env=lab: keep them in scope without it.
		oid := uuid.NewSHA1(uuid.NameSpaceOID, []byte("olympos-e2e-maker")).String()
		var g struct {
			IDs []string `json:"ids"`
		}
		// A killed run skips the cleanups below: its grant stays (harmless) and the lab cluster keeps no env
		// label, which makes it production for every later test. Restore env=lab first (Clusters › lab ›
		// Labels, or PATCH /clusters/{id}) before running again.
		if code, raw := admin.do("POST", "/grants", map[string]any{"object_id": oid, "roles": []string{"vault-maker"}, "scope": "olympos.io/cluster=lab"}, &g); code != 201 && !strings.Contains(raw, "already") {
			t.Fatalf("grant vault-maker on olympos.io/cluster=lab: %d %s", code, raw)
		}
		t.Cleanup(func() {
			for _, id := range g.IDs {
				if code, raw := admin.do("DELETE", "/grants/"+id, nil, nil); code >= 300 {
					t.Errorf("revoke grant %s: %d %s", id, code, raw)
				}
			}
		})
		noEnv := map[string]string{}
		for k, v := range c.Labels {
			if k != "env" {
				noEnv[k] = v
			}
		}
		// Registered first, so a failed PATCH below still restores env=lab.
		t.Cleanup(func() {
			if code, raw := admin.do("PATCH", "/clusters/"+labClusterID, map[string]any{"labels": c.Labels}, nil); code != 200 {
				t.Errorf("restore env=lab: %d %s", code, raw)
			}
		})
		admin.must("PATCH", "/clusters/"+labClusterID, map[string]any{"labels": noEnv}, nil, 200)

		path := "shop/prod-" + uuid.NewString()[:8]
		body := request("Add the payments webhook secret (e2e)", item(path, "webhook_secret", "create", val("webhook"), 0))
		var rf refusal
		code, raw := maker.do("POST", "/change-requests", body, nil)
		_ = json.Unmarshal([]byte(raw), &rf)
		if code != 422 || rf.Code != "production_confirmation_required" {
			t.Fatalf("create without production_confirmed: %d %s", code, raw)
		}
		body["production_confirmed"] = true
		var cr struct {
			ID                  string `json:"id"`
			Status              string `json:"status"`
			ProductionConfirmed bool   `json:"production_confirmed"`
			Environment         struct {
				TreatedAsProduction bool `json:"treated_as_production"`
			} `json:"environment"`
		}
		maker.must("POST", "/change-requests", body, &cr, 201)
		if cr.Status != "pending" || !cr.ProductionConfirmed || !cr.Environment.TreatedAsProduction {
			t.Fatalf("opened with production_confirmed: %+v", cr)
		}
		maker.must("POST", "/change-requests/"+cr.ID+"/cancel", nil, &cr, 200)
		if cr.Status != "cancelled" {
			t.Fatalf("withdrawn: status %s", cr.Status)
		}
	})
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
