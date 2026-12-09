package runner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
)

const (
	// identityFile holds the private key and the certificate as one file,
	// so that a renewal replaces both with a single rename.
	identityFile = "identity.pem"
	// lastConnectedFile records when the runner last had a stream open, for
	// "olympos-runner status".
	lastConnectedFile = "last-connected"
	runnerCNPrefix    = "runner/"
)

var (
	// ErrNotEnrolled is returned by LoadIdentity when the identity directory
	// holds no certificate.
	ErrNotEnrolled = errors.New("runner is not enrolled")
	// ErrCertExpired is returned with the identity by LoadIdentity when its
	// certificate has expired. A runner offline for longer than its
	// certificate's life cannot renew it: it enrolls again.
	ErrCertExpired = errors.New("runner certificate expired: re-enroll with a new install command")
	// ErrIdentityDamaged is returned by LoadIdentity for an identity file
	// that cannot be used (unparsable, or a key that does not match the
	// certificate). Only enrolling again helps.
	ErrIdentityDamaged = errors.New("identity damaged: re-enroll with a new install command")
)

// renewDue is when a certificate is renewed: at 2/3 of its life. Tests
// replace it.
var renewDue = func(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
}

// Identity is the runner's client certificate and its key. The server
// accepts only the newest certificate, so the client watches Changed and
// connects again when the certificate is renewed.
type Identity struct {
	dir string

	mu      sync.RWMutex
	cert    tls.Certificate
	leaf    *x509.Certificate
	changed chan struct{} // closed, and replaced, on each new certificate

	// store writes a new identity to dir (a seam for tests).
	store func(dir string, certDER []byte, key *ecdsa.PrivateKey) error
}

// LoadIdentity reads identity.pem (the key and the certificate) from dir.
// It returns ErrNotEnrolled when there is none, and ErrIdentityDamaged when
// it cannot be used. For an expired certificate it returns the identity
// together with ErrCertExpired, so that status can show the date.
func LoadIdentity(dir string) (*Identity, error) {
	b, err := os.ReadFile(filepath.Join(dir, identityFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	var certPEM, keyPEM []byte
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			if certPEM == nil {
				certPEM = pem.EncodeToMemory(blk)
			}
		case "PRIVATE KEY":
			keyPEM = pem.EncodeToMemory(blk)
		}
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%w (%s: %v)", ErrIdentityDamaged, filepath.Join(dir, identityFile), err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("%w (%s: %v)", ErrIdentityDamaged, filepath.Join(dir, identityFile), err)
	}
	pair.Leaf = leaf
	i := &Identity{dir: dir, cert: pair, leaf: leaf, changed: make(chan struct{}), store: writeIdentity}
	if i.Expired() {
		return i, fmt.Errorf("%w (expired %s)", ErrCertExpired, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return i, nil
}

// RunnerID is the runner's id, from the certificate's CN.
func (i *Identity) RunnerID() string {
	return strings.TrimPrefix(i.Leaf().Subject.CommonName, runnerCNPrefix)
}

// Leaf returns the current certificate.
func (i *Identity) Leaf() *x509.Certificate {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.leaf
}

// Serial is the current certificate's serial, in hex.
func (i *Identity) Serial() string { return i.Leaf().SerialNumber.Text(16) }

// NotAfter is when the current certificate expires.
func (i *Identity) NotAfter() time.Time { return i.Leaf().NotAfter }

// Expired reports whether the current certificate has expired.
func (i *Identity) Expired() bool { return !time.Now().Before(i.NotAfter()) }

// Changed returns a channel that is closed when the certificate is replaced.
func (i *Identity) Changed() <-chan struct{} {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.changed
}

// GetClientCertificate serves tls.Config.GetClientCertificate.
func (i *Identity) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	c := i.cert
	return &c, nil
}

// set makes certDER with key the current identity and wakes the watchers.
func (i *Identity) set(certDER []byte, key *ecdsa.PrivateKey) error {
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.cert = tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key, Leaf: leaf}
	i.leaf = leaf
	close(i.changed)
	i.changed = make(chan struct{})
	return nil
}

// newKeyAndCSR makes an ECDSA P-256 key and a CSR. The server ignores the
// subject and signs the identity it chose.
func newKeyAndCSR() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "olympos-runner"},
	}, key)
	return key, csr, err
}

// writeIdentity stores the key and the certificate in dir (0700) as one
// file (0600), replaced by a single rename: a crash leaves the old identity
// or the new one, never a mix.
func writeIdentity(dir string, certDER []byte, key *ecdsa.PrivateKey) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})...)
	return writeFileAtomic(filepath.Join(dir, identityFile), b, 0o600)
}

// writeFileAtomic writes b to path through a temporary file in the same
// directory. The file is synced before the rename and the directory after
// it, so that the new content survives a crash.
func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// loadCAPool reads the CA bundle at path.
func loadCAPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("CA file: %w", err)
	}
	return poolFromPEM(b)
}

func poolFromPEM(b []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("CA file holds no PEM certificate")
	}
	return pool, nil
}

// Enroll exchanges the install token for the runner's certificate. The TLS
// handshake checks the gateway against caPEM before the token is sent, so a
// token goes only to a server the CA vouches for. It then writes ca.crt to
// cfg.CAFile, tls.crt and tls.key to cfg.IdentityDir, and returns the
// identity. Nothing is written when the enrollment fails.
func Enroll(ctx context.Context, cfg Config, caPEM []byte, token string, version string) (*Identity, error) {
	if cfg.Server == "" {
		return nil, errors.New("no server: pass --server")
	}
	if token == "" {
		return nil, errors.New("empty install token")
	}
	pool, err := poolFromPEM(caPEM)
	if err != nil {
		return nil, fmt.Errorf("--ca: %w", err)
	}
	key, csr, err := newKeyAndCSR()
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(cfg.Server, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: cfg.serverName(),
	})))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := pb.NewRunnerGatewayClient(conn).Enroll(ctx, &pb.RunnerEnrollRequest{
		BootstrapToken: token, CsrDer: csr, RunnerVersion: version,
	})
	if err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.CAFile), 0o755); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(cfg.CAFile, normalizePEM(caPEM), 0o644); err != nil {
		return nil, fmt.Errorf("write CA: %w", err)
	}
	if err := writeIdentity(cfg.IdentityDir, resp.CertDer, key); err != nil {
		return nil, fmt.Errorf("write identity: %w", err)
	}
	return LoadIdentity(cfg.IdentityDir)
}

// normalizePEM keeps only the certificate blocks of b.
func normalizePEM(b []byte) []byte {
	var out []byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		if blk.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(blk)...)
		}
	}
}

// Renewal retry bounds.
var (
	renewMinRetry = 10 * time.Second
	renewMaxRetry = 10 * time.Minute
)

// RenewLoop renews the certificate at 2/3 of its life, through
// RunnerGateway.RenewCert, until ctx ends (it then returns nil). A failed
// renewal is tried again with backoff; once the certificate has expired it
// cannot be renewed, and RenewLoop returns an error that says to enroll
// again. The new certificate is the identity from then on and the stream
// that used the old one is ended (Changed).
func (i *Identity) RenewLoop(ctx context.Context, cfg Config, log *slog.Logger) error {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	retry := renewMinRetry
	for {
		due := renewDue(i.Leaf())
		if !sleep(ctx, time.Until(due)) {
			return nil
		}
		if i.Expired() {
			return fmt.Errorf("%w (expired %s)", ErrCertExpired, i.NotAfter().UTC().Format(time.RFC3339))
		}
		certDER, key, err := i.renew(ctx, cfg)
		if err == nil {
			log.Info("certificate renewed", "expires", i.NotAfter())
			retry = renewMinRetry
			// The live identity is new and the server accepts only it:
			// from here on only the storing is retried, never the renewal.
			if !i.storeUntilDone(ctx, certDER, key, log) {
				return nil
			}
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		wait := retry + time.Duration(mrand.Int64N(int64(retry/2)+1))
		log.Error("certificate renewal failed", "err", err, "retry_in", wait.Round(time.Second))
		retry = min(retry*2, renewMaxRetry)
		if !sleep(ctx, wait) {
			return nil
		}
	}
}

// storeUntilDone writes the renewed identity to disk, trying again with
// backoff until it works (true) or ctx ends (false). Until it works, a
// restart would load the old certificate, which the server no longer
// accepts.
func (i *Identity) storeUntilDone(ctx context.Context, certDER []byte, key *ecdsa.PrivateKey, log *slog.Logger) bool {
	retry := renewMinRetry
	for {
		err := i.store(i.dir, certDER, key)
		if err == nil {
			return true
		}
		wait := retry + time.Duration(mrand.Int64N(int64(retry/2)+1))
		log.Error("the renewed certificate is in use but could not be stored; a restart would need a new install command",
			"err", err, "retry_in", wait.Round(time.Second))
		retry = min(retry*2, renewMaxRetry)
		if !sleep(ctx, wait) {
			return false
		}
	}
}

// sleep waits d; false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// renew asks for a new certificate and makes it the identity. The server
// accepts only the new one from then on. The caller stores it.
func (i *Identity) renew(ctx context.Context, cfg Config) ([]byte, *ecdsa.PrivateKey, error) {
	pool, err := loadCAPool(cfg.CAFile)
	if err != nil {
		return nil, nil, err
	}
	key, csr, err := newKeyAndCSR()
	if err != nil {
		return nil, nil, err
	}
	conn, err := grpc.NewClient(cfg.Server, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: cfg.serverName(),
		GetClientCertificate: i.GetClientCertificate,
	})))
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := pb.NewRunnerGatewayClient(conn).RenewCert(rctx, &pb.RenewCertRequest{CsrDer: csr})
	if err != nil {
		return nil, nil, err
	}
	if err := i.set(resp.CertDer, key); err != nil {
		return nil, nil, err
	}
	return resp.CertDer, key, nil
}

// touchLastConnected records now as the last time a stream was open.
func (i *Identity) touchLastConnected(t time.Time) error {
	return writeFileAtomic(filepath.Join(i.dir, lastConnectedFile), []byte(t.UTC().Format(time.RFC3339)+"\n"), 0o600)
}

// LastConnected reads the last connection time recorded in dir.
func LastConnected(dir string) (time.Time, bool) {
	b, err := os.ReadFile(filepath.Join(dir, lastConnectedFile))
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t, err == nil
}

// WriteStatus prints what "olympos-runner status" shows: whether the runner
// is enrolled, its certificate's expiry and its last connection. It
// returns ErrNotEnrolled or ErrCertExpired after printing, so that the
// command can exit non-zero.
func WriteStatus(w io.Writer, cfg Config) error {
	ident, err := LoadIdentity(cfg.IdentityDir)
	if errors.Is(err, ErrNotEnrolled) {
		fmt.Fprintln(w, "enrolled: no")
		return ErrNotEnrolled
	}
	if errors.Is(err, ErrIdentityDamaged) {
		fmt.Fprintln(w, "enrolled: yes (identity damaged)")
		fmt.Fprintln(w, "re-enroll: identity damaged")
		return err
	}
	if ident == nil {
		return err
	}
	fmt.Fprintln(w, "enrolled: yes")
	fmt.Fprintln(w, "runner:", ident.RunnerID())
	fmt.Fprintln(w, "server:", cfg.Server)
	fmt.Fprintln(w, "certificate expires:", ident.NotAfter().UTC().Format(time.RFC3339))
	if t, ok := LastConnected(cfg.IdentityDir); ok {
		fmt.Fprintln(w, "last connection:", t.Format(time.RFC3339))
	} else {
		fmt.Fprintln(w, "last connection: never")
	}
	if errors.Is(err, ErrCertExpired) {
		fmt.Fprintln(w, "re-enroll: certificate expired")
		return ErrCertExpired
	}
	return err
}
