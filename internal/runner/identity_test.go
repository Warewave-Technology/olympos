package runner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/pki"
)

func TestEnrollReadsTokenFromStdin(t *testing.T) {
	// The command reads the token from stdin (see cmd/olympos-runner); Enroll
	// takes it as a string and never puts it on a command line or in a file.
	e := startGateway(t)
	id, token := e.newRunner(t)
	cfg := e.config(t)

	ident, err := Enroll(context.Background(), cfg, caPEM(e.ca), token, "v-test")
	if err != nil {
		t.Fatal(err)
	}
	if ident.RunnerID() != id.String() || ident.Leaf().Subject.CommonName != "runner/"+id.String() {
		t.Fatalf("CN %q, want runner/%s", ident.Leaf().Subject.CommonName, id)
	}
	if o := ident.Leaf().Subject.Organization; len(o) != 1 || o[0] != "olympos-runner" {
		t.Fatalf("O = %v", o)
	}
	for path, want := range map[string]os.FileMode{
		filepath.Join(cfg.IdentityDir, "identity.pem"): 0o600,
		cfg.IdentityDir: 0o700,
		cfg.CAFile:      0o644,
	} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode %o, want %o", path, fi.Mode().Perm(), want)
		}
	}
	if b, _ := os.ReadFile(cfg.CAFile); !bytes.Equal(b, caPEM(e.ca)) {
		t.Errorf("ca.crt is not the CA that was passed")
	}
	// The identity on disk loads again, and the token was used up.
	again, err := LoadIdentity(cfg.IdentityDir)
	if err != nil || again.Serial() != ident.Serial() {
		t.Fatalf("LoadIdentity: %v", err)
	}
	if _, err := Enroll(context.Background(), e.config(t), caPEM(e.ca), token, "v-test"); err == nil {
		t.Fatal("a used token enrolled again")
	}
	var serial string
	if err := e.db.QueryRow(context.Background(), `SELECT cert_serial FROM restore_runners WHERE id = $1`, id).Scan(&serial); err != nil || serial != ident.Serial() {
		t.Fatalf("server serial %q (%v), runner %q", serial, err, ident.Serial())
	}
}

func TestEnrollRefusesWrongCA(t *testing.T) {
	e := startGateway(t)
	id, token := e.newRunner(t)
	other := startGateway(t) // another CA
	cfg := e.config(t)

	_, err := Enroll(context.Background(), cfg, caPEM(other.ca), token, "v-test")
	if err == nil {
		t.Fatal("enrolled against a gateway the CA does not vouch for")
	}
	// The handshake failed before the token was sent: the server never saw
	// an Enroll call, so the token is still there and still usable.
	var hash *string
	var enrolled int
	if err := e.db.QueryRow(context.Background(), `SELECT token_hash FROM restore_runners WHERE id = $1`, id).Scan(&hash); err != nil || hash == nil {
		t.Fatalf("token was consumed: %v %v", hash, err)
	}
	if err := e.db.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE action = 'restore_runner.enrolled'`).Scan(&enrolled); err != nil || enrolled != 0 {
		t.Fatalf("enrolled events %d (%v)", enrolled, err)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("the error shows the token: %v", err)
	}
	// Nothing was written.
	for _, p := range []string{cfg.CAFile, filepath.Join(cfg.IdentityDir, "identity.pem")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	if _, err := Enroll(context.Background(), cfg, caPEM(e.ca), token, "v-test"); err != nil {
		t.Fatalf("the token is no longer usable: %v", err)
	}
}

func TestLoadIdentityStates(t *testing.T) {
	cfg := testConfig(t, "127.0.0.1:1")
	if _, err := LoadIdentity(cfg.IdentityDir); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("empty dir: %v", err)
	}
	selfSignedIdentity(t, cfg, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	ident, err := LoadIdentity(cfg.IdentityDir)
	if !errors.Is(err, ErrCertExpired) || ident == nil || !ident.Expired() {
		t.Fatalf("expired: %v %v", ident, err)
	}
	var out bytes.Buffer
	if err := WriteStatus(&out, cfg); !errors.Is(err, ErrCertExpired) {
		t.Fatalf("status err = %v", err)
	}
	if !strings.Contains(out.String(), "re-enroll: certificate expired") || !strings.Contains(out.String(), "enrolled: yes") ||
		!strings.Contains(out.String(), "last connection: never") {
		t.Fatalf("status:\n%s", out.String())
	}
	selfSignedIdentity(t, cfg, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	ident, err = LoadIdentity(cfg.IdentityDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ident.touchLastConnected(time.Now()); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := WriteStatus(&out, cfg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "re-enroll") || strings.Contains(out.String(), "never") || !strings.Contains(out.String(), "certificate expires:") {
		t.Fatalf("status:\n%s", out.String())
	}
	out.Reset()
	cfg.IdentityDir = t.TempDir()
	if err := WriteStatus(&out, cfg); !errors.Is(err, ErrNotEnrolled) || !strings.Contains(out.String(), "enrolled: no") {
		t.Fatalf("not enrolled: %v %q", err, out.String())
	}
}

func TestRenewLoopRenewsAndReconnects(t *testing.T) {
	e := startGateway(t)
	id, token := e.newRunner(t)
	cfg := e.config(t)
	ident, err := Enroll(context.Background(), cfg, caPEM(e.ca), token, "v-test")
	if err != nil {
		t.Fatal(err)
	}
	old := ident.Serial()

	h := newFakeHandler()
	c := NewClient(cfg, ident, h, discardLog())
	c.minBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "first connection", 5*time.Second, func() bool { return e.gw.RunnerConnected(id) })

	// The certificate is due now, once.
	oldDue := renewDue
	renewDue = func(leaf *x509.Certificate) time.Time {
		if leaf.SerialNumber.Text(16) == old {
			return time.Now()
		}
		return time.Now().Add(time.Hour)
	}
	t.Cleanup(func() { renewDue = oldDue })
	renewDone := make(chan error, 1)
	go func() { renewDone <- ident.RenewLoop(ctx, cfg, discardLog()) }()

	waitFor(t, "renewed certificate", 5*time.Second, func() bool { return ident.Serial() != old })
	// The new certificate is stored, and the runner connects again with it
	// (the server accepts only the current serial).
	waitFor(t, "the identity on disk", 5*time.Second, func() bool {
		stored, err := LoadIdentity(cfg.IdentityDir)
		return err == nil && stored.Serial() == ident.Serial()
	})
	waitFor(t, "a second stream", 5*time.Second, func() bool { return h.helloCount() >= 2 && e.gw.RunnerConnected(id) })
	var serial string
	if err := e.db.QueryRow(context.Background(), `SELECT cert_serial FROM restore_runners WHERE id = $1`, id).Scan(&serial); err != nil || serial != ident.Serial() {
		t.Fatalf("server serial %q (%v), runner %q", serial, err, ident.Serial())
	}
	cancel()
	if err := <-renewDone; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRenewLoopExpiredIsFatal(t *testing.T) {
	cfg := testConfig(t, "127.0.0.1:1")
	selfSignedIdentity(t, cfg, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	ident, err := LoadIdentity(cfg.IdentityDir)
	if !errors.Is(err, ErrCertExpired) {
		t.Fatal(err)
	}
	err = ident.RenewLoop(context.Background(), cfg, discardLog())
	if err == nil || !strings.Contains(err.Error(), "re-enroll") {
		t.Fatalf("RenewLoop = %v", err)
	}
}

func TestIdentityDamagedAsksForReenroll(t *testing.T) {
	cfg := testConfig(t, "127.0.0.1:1")
	selfSignedIdentity(t, cfg, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	good, err := os.ReadFile(filepath.Join(cfg.IdentityDir, "identity.pem"))
	if err != nil {
		t.Fatal(err)
	}
	// A key that does not belong to the certificate.
	other := testConfig(t, "127.0.0.1:1")
	selfSignedIdentity(t, other, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	otherPEM, _ := os.ReadFile(filepath.Join(other.IdentityDir, "identity.pem"))
	keyEnd := bytes.Index(good, []byte("-----END PRIVATE KEY-----\n")) + len("-----END PRIVATE KEY-----\n")
	otherKeyEnd := bytes.Index(otherPEM, []byte("-----END PRIVATE KEY-----\n")) + len("-----END PRIVATE KEY-----\n")
	mismatched := append(append([]byte{}, otherPEM[:otherKeyEnd]...), good[keyEnd:]...)

	for name, body := range map[string][]byte{"mismatch": mismatched, "garbage": []byte("not a pem\n"), "certOnly": good[keyEnd:]} {
		if err := os.WriteFile(filepath.Join(cfg.IdentityDir, "identity.pem"), body, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadIdentity(cfg.IdentityDir)
		if !errors.Is(err, ErrIdentityDamaged) || errors.Is(err, ErrNotEnrolled) || !strings.Contains(err.Error(), "re-enroll") {
			t.Fatalf("%s: LoadIdentity = %v", name, err)
		}
	}
	var out bytes.Buffer
	if err := WriteStatus(&out, cfg); !errors.Is(err, ErrIdentityDamaged) || !strings.Contains(out.String(), "re-enroll: identity damaged") {
		t.Fatalf("status: %v %q", err, out.String())
	}
}

func TestRenewStoreFailureDoesNotRerenew(t *testing.T) {
	var renews atomic.Int32
	var ca *pki.CA
	f := &fakeServer{}
	f.renew = func(_ context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error) {
		renews.Add(1)
		c, err := ca.SignRunnerCSR(req.CsrDer, uuid.NewString(), 24*time.Hour)
		if err != nil {
			return nil, err
		}
		return &pb.RenewCertResponse{CertDer: c.Raw}, nil
	}
	var addr string
	addr, ca = startFake(t, f)
	cfg, ident := fakeSetup(t, addr, ca)
	old := ident.Serial()

	oldMin, oldMax := renewMinRetry, renewMaxRetry
	renewMinRetry, renewMaxRetry = 10*time.Millisecond, 20*time.Millisecond
	oldDue := renewDue
	renewDue = func(leaf *x509.Certificate) time.Time {
		if leaf.SerialNumber.Text(16) == old {
			return time.Now()
		}
		return time.Now().Add(time.Hour)
	}
	t.Cleanup(func() { renewMinRetry, renewMaxRetry, renewDue = oldMin, oldMax, oldDue })

	var stores atomic.Int32
	var stored atomic.Value
	ident.store = func(dir string, certDER []byte, key *ecdsa.PrivateKey) error {
		if stores.Add(1) <= 3 {
			return errors.New("disk full")
		}
		stored.Store(certDER)
		return writeIdentity(dir, certDER, key)
	}
	changed := ident.Changed()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ident.RenewLoop(ctx, cfg, discardLog()) }()

	waitFor(t, "the store to succeed", 5*time.Second, func() bool { return stored.Load() != nil })
	time.Sleep(100 * time.Millisecond) // a wrong second renewal would show now
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := renews.Load(); n != 1 {
		t.Fatalf("%d RenewCert calls, want 1", n)
	}
	if n := stores.Load(); n != 4 {
		t.Fatalf("%d store attempts, want 4 (3 failures, 1 success)", n)
	}
	select {
	case <-changed:
	default:
		t.Fatal("Changed did not fire")
	}
	select {
	case <-ident.Changed():
		t.Fatal("Changed fired twice")
	default:
	}
	if ident.Serial() == old {
		t.Fatal("identity not renewed")
	}
	if loaded, err := LoadIdentity(cfg.IdentityDir); err != nil || loaded.Serial() != ident.Serial() {
		t.Fatalf("stored identity: %v", err)
	}
}
