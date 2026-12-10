package runnerwire

import (
	"bytes"
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/synthetic/spec"
)

func TestSealPasswordRoundTrip(t *testing.T) {
	priv, err := spec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	run, runner := uuid.NewString(), uuid.NewString()
	pw := []byte("s3cret-pw")
	enc, ct, err := SealPassword(priv.PublicKey().Bytes(), run, runner, pw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenPassword(priv, run, runner, enc, ct)
	if err != nil || !bytes.Equal(got, pw) {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := OpenPassword(priv, uuid.NewString(), runner, enc, ct); err == nil {
		t.Error("another run id opened")
	}
	if _, err := OpenPassword(priv, run, uuid.NewString(), enc, ct); err == nil {
		t.Error("another runner id opened")
	}
	if _, _, err := SealPassword(priv.PublicKey().Bytes(), "a:b", runner, pw); err == nil {
		t.Error("run id with colon sealed")
	}
	if _, _, err := SealPassword(priv.PublicKey().Bytes(), run, "a:b", pw); err == nil {
		t.Error("runner id with colon sealed")
	}
}

func TestServerFailedCodes(t *testing.T) {
	want := []string{"docker_not_isolated", "docker_no_quota", "image_pull", "no_space", "container_exited", "disk_full", "oom_killed", "not_ready", "invalid_request", "internal", "image_unsupported"}
	if len(ServerFailedCodes) != len(want) {
		t.Fatalf("%v", ServerFailedCodes)
	}
	for i := range want {
		if ServerFailedCodes[i] != want[i] {
			t.Fatalf("%v", ServerFailedCodes)
		}
	}
}
