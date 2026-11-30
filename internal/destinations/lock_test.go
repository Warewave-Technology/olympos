//go:build dev

package destinations_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/destinations"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// TestS3ObjectLockProbe: on a bucket with Object Lock the probe is written
// locked and its lock extended (object_lock step); without the retention
// permissions the test fails, a configuration the key may not read is a
// warning, and a bucket without Object Lock passes the step (#79).
func TestS3ObjectLockProbe(t *testing.T) {
	srv := testutil.MinIO(t)
	ctx := context.Background()
	rc, err := minio.New(srv.HostPort, &minio.Options{Creds: credentials.NewStaticV4(srv.RootUser, srv.RootPassword, ""), BucketLookup: minio.BucketLookupPath})
	if err != nil {
		t.Fatal(err)
	}
	bucket := func(lock bool) string {
		name := "p-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
		if err := rc.MakeBucket(ctx, name, minio.MakeBucketOptions{ObjectLocking: lock}); err != nil {
			t.Fatal(err)
		}
		return name
	}
	p := &destinations.Prober{}
	test := func(b, user, policy string) destinations.Report {
		ak, sk := srv.MinIOUser(t, user+"-"+b[2:10], policy)
		return p.TestS3(ctx, blob.S3Target{Name: "s3", Bucket: b, Prefix: "olympos", EndpointOverride: srv.Endpoint, PathStyle: true, AccessKeyID: ak, SecretKey: sk})
	}

	locked := bucket(true)
	before := time.Now()
	rep := test(locked, "ok", testutil.NoDeleteS3Policy(locked))
	if st := stepOf(&rep, destinations.StepObjectLock); !rep.OK || st == nil || !st.OK || !strings.Contains(st.Detail, "compliance mode") {
		t.Fatalf("lock bucket: %+v", rep)
	}
	if st := stepOf(&rep, destinations.StepDeleteRefused); st == nil || !st.OK {
		t.Fatalf("delete step: %+v", rep.Steps)
	}
	mode, until, err := rc.GetObjectRetention(ctx, locked, rep.ProbePath, "")
	if err != nil || mode == nil || *mode != minio.Compliance || until == nil {
		t.Fatalf("probe retention: %v %v %v", mode, until, err)
	}
	// The probe is locked for blob.ShortLock in all, its extension
	// included (security review v0.5 #22).
	if until.After(time.Now().Add(blob.ShortLock)) || until.Before(before.Add(blob.ShortLock).Truncate(time.Second)) {
		t.Fatalf("probe locked until %s, want about %s from the test", until, blob.ShortLock)
	}

	// No s3:PutObjectRetention: the locked probe cannot be written.
	noPut := strings.ReplaceAll(testutil.NoDeleteS3Policy(locked), `,"s3:PutObjectRetention"`, "")
	rep = test(locked, "noput", noPut)
	if st := stepOf(&rep, destinations.StepWrite); rep.OK || st == nil || st.OK || !strings.Contains(st.Detail, "s3:PutObjectRetention") {
		t.Fatalf("without s3:PutObjectRetention: %+v", rep)
	}
	// No s3:GetObjectRetention: written, but the lock cannot be checked, as
	// a run could not extend it: the test fails.
	noGet := strings.ReplaceAll(testutil.NoDeleteS3Policy(locked), `,"s3:GetObjectRetention"`, "")
	rep = test(locked, "noget", noGet)
	if st := stepOf(&rep, destinations.StepObjectLock); rep.OK || st == nil || st.OK || !strings.Contains(st.Detail, "s3:GetObjectRetention") {
		t.Fatalf("without s3:GetObjectRetention: %+v", rep)
	}
	// The v0.4 policy: the configuration cannot be read, a warning only.
	rep = test(locked, "v04", testutil.NoLockS3Policy(locked))
	if st := stepOf(&rep, destinations.StepObjectLock); !rep.OK || st == nil || st.OK || !strings.Contains(st.Detail, "s3:GetBucketObjectLockConfiguration") {
		t.Fatalf("v0.4 policy: %+v", rep)
	}

	plain := bucket(false)
	rep = test(plain, "plain", testutil.NoDeleteS3Policy(plain))
	if st := stepOf(&rep, destinations.StepObjectLock); !rep.OK || st == nil || !st.OK || !strings.Contains(st.Detail, "no Object Lock") {
		t.Fatalf("plain bucket: %+v", rep)
	}
}

// Saving a destination whose key cannot read the Object Lock configuration
// returns the warning.
func TestS3ObjectLockWarning(t *testing.T) {
	srv := testutil.MinIO(t)
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		return []server.Module{&destinations.API{DB: e.DB, Log: e.Log, KV: e.KV, Env: e.Envelope}}
	}})
	admin := e.Login(e.Principal("ada", "Member", "admin"))
	rc, err := minio.New(srv.HostPort, &minio.Options{Creds: credentials.NewStaticV4(srv.RootUser, srv.RootPassword, ""), BucketLookup: minio.BucketLookupPath})
	if err != nil {
		t.Fatal(err)
	}
	b := "w-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	if err := rc.MakeBucket(context.Background(), b, minio.MakeBucketOptions{ObjectLocking: true}); err != nil {
		t.Fatal(err)
	}
	ak, sk := srv.MinIOUser(t, "warn-"+b[2:10], testutil.NoLockS3Policy(b))
	code, body := admin.Raw("POST", "/api/v1/destinations", map[string]any{"name": "s3-v04", "kind": "s3", "bucket": b, "prefix": "olympos",
		"endpoint_override": srv.Endpoint, "path_style": true, "auth": "access_key", "access_key_id": ak,
		"secret_key": map[string]any{"source": "stored", "value": sk}})
	if code != 201 || !strings.Contains(body, "Object Lock: cannot read") {
		t.Fatalf("create: %d %s", code, body)
	}
}
