//go:build e2e

package e2e

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// lockedBucket is the lab's MinIO bucket with Object Lock (no default
// retention), set up by the minio-lock-setup Job.
const lockedBucket = "backups-locked"

// objectLock is one object's Object Lock as mc reports it.
type objectLock struct {
	Mode  string    `json:"mode"`
	Until time.Time `json:"until"`
	Path  string    `json:"urlpath"`
}

// objectLocks returns the Object Lock of every object under prefix of the
// locked bucket, by key (mc retention info, as MinIO root).
func objectLocks(t *testing.T, prefix string) map[string]objectLock {
	t.Helper()
	pod := "mc-e2e-retention"
	_, _ = runOK(t, "kubectl", "-n", "olympos", "delete", "pod", pod, "--ignore-not-found", "--now")
	run(t, "kubectl", "-n", "olympos", "run", pod, "--restart=Never",
		"--image=cgr.dev/chainguard/minio-client:latest", "--image-pull-policy=IfNotPresent",
		"--env=MC_HOST_u=http://lab-root:lab-root-password@minio.olympos.svc:9000", "--",
		"retention", "info", "--recursive", "--json", "u/"+lockedBucket+"/"+prefix)
	defer func() { _, _ = runOK(t, "kubectl", "-n", "olympos", "delete", "pod", pod, "--now") }()
	run(t, "kubectl", "-n", "olympos", "wait", "--for=jsonpath={.status.phase}=Succeeded", "pod/"+pod, "--timeout=90s")
	out := run(t, "kubectl", "-n", "olympos", "logs", pod)
	locks := map[string]objectLock{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var l objectLock
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatalf("mc retention info: %v: %q", err, line)
		}
		locks[strings.TrimPrefix(l.Path, "u/"+lockedBucket+"/")] = l
	}
	return locks
}

// checkLocked fails unless every object under dir whose key holds the run
// id is locked in compliance mode until a date in [from, to], and there are
// at least want of them.
func checkLocked(t *testing.T, what, dir, runID string, want int, from, to time.Time) {
	t.Helper()
	n := 0
	for k, l := range objectLocks(t, dir) {
		if !strings.Contains(k, runID) {
			continue
		}
		n++
		if l.Mode != "COMPLIANCE" || l.Until.Before(from.Truncate(time.Second)) || l.Until.After(to) {
			t.Errorf("%s: %s locked %q until %s, want COMPLIANCE until %s..%s", what, k, l.Mode, l.Until, from, to)
		}
	}
	if n < want {
		t.Fatalf("%s: %d objects of run %s under %s, want at least %d", what, n, runID, dir, want)
	}
}

// TestM2ObjectLock: on a bucket with Object Lock, Test destination checks the
// probe's lock, and a backup's blob and manifest are locked in compliance
// mode for the copy's tier from the upload (#79): a manual run is daily, so
// 7 days with the default retention.
func TestM2ObjectLock(t *testing.T) {
	if labClusterID == "" {
		t.Skip("needs TestM1EnrollInventoryDiscovery")
	}
	run(t, "kubectl", "-n", "olympos", "wait", "--for=condition=complete", "job/minio-lock-setup", "--timeout=180s")
	admin := login(t, devAdminOID, "Lab Admin")
	pg := labTarget(t, admin, "orders-pg")
	cred := map[string]any{"source": "stored", "username": "backup", "password": "CANARY-lab-pg-password"}

	d := ensureDestination(t, admin, map[string]any{
		"name": "lab-minio-locked", "kind": "s3", "endpoint_override": "http://minio.olympos.svc:9000", "region": "us-east-1",
		"bucket": lockedBucket, "prefix": "olympos", "path_style": true, "auth": "access_key",
		"access_key_id": "olympos-backup", "secret_key": map[string]any{"source": "stored", "value": "lab-backup-secret-key"},
	})
	var dest struct {
		LastTest struct {
			OK    bool `json:"ok"`
			Steps []struct {
				Name   string `json:"name"`
				OK     bool   `json:"ok"`
				Detail string `json:"detail"`
			} `json:"steps"`
		} `json:"last_test"`
	}
	admin.must("POST", "/destinations/"+d["id"].(string)+"/test", nil, &dest.LastTest, 200)
	lockStep := false
	for _, s := range dest.LastTest.Steps {
		if s.Name == "object_lock" {
			lockStep = s.OK && strings.Contains(s.Detail, "compliance mode")
		}
	}
	if !dest.LastTest.OK || !lockStep {
		t.Fatalf("Test destination on the locked bucket: %+v", dest.LastTest)
	}

	job := ensureJobTo(t, admin, pg.ID, d["id"].(string), cred)
	before := time.Now()
	r := runAndWait(t, admin, job, "manual")
	if r.Status != "succeeded" || r.BlobPath == "" {
		t.Fatalf("run: %+v", r)
	}
	// The blob and its manifest.
	checkLocked(t, "logical run", r.BlobPath[:strings.LastIndex(r.BlobPath, "/")+1], r.ID.String(), 2,
		before.AddDate(0, 0, 7), time.Now().AddDate(0, 0, 7).Add(time.Minute))
}
