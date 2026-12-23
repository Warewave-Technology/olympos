package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/tags"

	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// DefaultS3Region is used when a destination has no region.
const DefaultS3Region = "us-east-1"

// s3SinglePutMax: uploads that end within this many bytes go as a single
// PutObject with If-None-Match: * (atomic no-overwrite); longer streams go
// multipart with the configured part size.
const s3SinglePutMax = 8 << 20

// S3Target is everything needed to open one S3 bucket. SecretKey is the
// plaintext secret access key; callers drop the target after OpenS3.
type S3Target struct {
	Name             string
	Bucket           string
	Region           string
	Prefix           string
	EndpointOverride string // http(s)://host[:port] of an S3-compatible service; "" = AWS
	PathStyle        bool
	AccessKeyID      string
	SecretKey        string
}

// S3Endpoint returns the endpoint URL (scheme://host[:port]) of t.
func (t S3Target) S3Endpoint() string {
	if t.EndpointOverride != "" {
		return strings.TrimRight(t.EndpointOverride, "/")
	}
	return "https://s3." + t.region() + ".amazonaws.com"
}

func (t S3Target) region() string {
	if t.Region == "" {
		return DefaultS3Region
	}
	return t.Region
}

// S3 writes to one S3 bucket. It implements Writer and the probe
// operations used by the destination test.
type S3 struct {
	c        *minio.Client
	bucket   string
	prefix   string
	partSize uint64
	endpoint string

	lockMu    sync.Mutex
	lockKnown bool  // locks and lockErr hold the bucket's answer
	locks     bool  // the bucket has Object Lock enabled
	lockErr   error // ErrLockConfigDenied, or nil
}

var (
	_ Writer = (*S3)(nil)
	_ Locker = (*S3)(nil)
)

// ErrLockConfigDenied: the credential may not read the bucket's Object Lock
// configuration (s3:GetBucketObjectLockConfiguration). Uploads then set no
// lock of their own, as before v0.5: a bucket default retention still
// applies. Test destination warns.
var ErrLockConfigDenied = errors.New("cannot read the bucket's Object Lock configuration: grant s3:GetBucketObjectLockConfiguration on the bucket")

// OpenS3 builds an S3 client with static credentials. TLS is decided by the
// endpoint scheme; certificates are verified against the system roots plus
// opts.CABundleFile.
func OpenS3(t S3Target, opts StorageOptions) (*S3, error) {
	if t.Bucket == "" {
		return nil, errors.New("destination needs a bucket")
	}
	if t.AccessKeyID == "" || t.SecretKey == "" {
		return nil, errors.New("destination needs an access key id and a secret key")
	}
	ep := t.S3Endpoint()
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("invalid S3 endpoint %q: use scheme://host[:port]", ep)
	}
	tr, err := opts.S3Transport()
	if err != nil {
		return nil, err
	}
	lookup := minio.BucketLookupDNS
	if t.PathStyle {
		lookup = minio.BucketLookupPath
	}
	c, err := minio.New(u.Host, &minio.Options{
		Creds:        credentials.NewStaticV4(t.AccessKeyID, t.SecretKey, ""),
		Secure:       u.Scheme == "https",
		Region:       t.region(),
		BucketLookup: lookup,
		Transport:    tr,
		MaxRetries:   4,
	})
	if err != nil {
		return nil, errors.New("s3 client: " + DescribeS3(err))
	}
	c.SetAppInfo("olympos", "1")
	return &S3{c: c, bucket: t.Bucket, prefix: strings.Trim(t.Prefix, "/"), partSize: opts.partSize(), endpoint: u.Scheme + "://" + u.Host}, nil
}

// Prefix implements Writer.
func (s *S3) Prefix() string { return s.prefix }

// Endpoint is scheme://host of the S3 service (for reports).
func (s *S3) Endpoint() string { return s.endpoint }

// CheckBucket verifies the endpoint is reachable (TLS verified) and the
// bucket exists. It needs s3:ListBucket on the bucket.
func (s *S3) CheckBucket(ctx context.Context) error {
	ok, err := s.c.BucketExists(ctx, s.bucket)
	if err != nil {
		if r := minio.ToErrorResponse(err); r.StatusCode == http.StatusForbidden {
			return fmt.Errorf("%s: grant s3:ListBucket on the bucket (needed to check that it exists and that backups are never overwritten)", DescribeS3(err))
		}
		return errors.New(DescribeS3(err))
	}
	if !ok {
		return fmt.Errorf("bucket %q does not exist", s.bucket)
	}
	return nil
}

// exists reports whether an object exists (needs s3:ListBucket so a
// missing key is 404, not 403).
func (s *S3) exists(ctx context.Context, path string) (bool, error) {
	_, err := s.c.StatObject(ctx, s.bucket, path, minio.StatObjectOptions{})
	if err == nil {
		return true, nil
	}
	r := minio.ToErrorResponse(err)
	if r.StatusCode == http.StatusNotFound || r.Code == "NoSuchKey" || r.Code == "NotFound" {
		return false, nil
	}
	return false, errors.New(DescribeS3(err))
}

// Upload implements Writer. It streams r with unknown length: the first
// s3SinglePutMax bytes are buffered; a stream that ends there is one
// PutObject with If-None-Match: * (the service refuses an overwrite
// atomically where supported), a longer one is a multipart upload with the
// configured part size (memory: one part). Before writing, a HEAD refuses
// an existing key (multipart completion carries no condition in the client
// library, so for large objects this check is the overwrite guard; keys
// contain the run ID, so a collision would be a bug, and Object Lock /
// versioning protect the bucket anyway). sha256 and the byte count are
// computed while streaming; tags are set with the upload (x-amz-tagging).
//
// On a bucket with Object Lock (Locks) every upload must name its lock
// (UploadLocked): Upload refuses, so no code path writes an object without
// one.
func (s *S3) Upload(ctx context.Context, path string, r io.Reader, contentType string, tags map[string]string) (UploadResult, error) {
	return s.upload(ctx, path, r, contentType, tags, time.Time{})
}

// UploadLocked implements Locker: on a bucket with Object Lock the object is
// written with a compliance-mode retention until until (with the upload, so
// it is never stored unlocked); elsewhere it is Upload.
func (s *S3) UploadLocked(ctx context.Context, path string, r io.Reader, contentType string, tags map[string]string, until time.Time) (UploadResult, error) {
	if until.IsZero() {
		return UploadResult{}, fmt.Errorf("upload %s: no lock date", path)
	}
	return s.upload(ctx, path, r, contentType, tags, until)
}

func (s *S3) upload(ctx context.Context, path string, r io.Reader, contentType string, tags map[string]string, until time.Time) (UploadResult, error) {
	if err := validPath(path); err != nil {
		return UploadResult{}, err
	}
	locks, err := s.Locks(ctx)
	if err != nil && !errors.Is(err, ErrLockConfigDenied) {
		return UploadResult{}, fmt.Errorf("upload %s: %s", path, err)
	}
	if locks && until.IsZero() {
		return UploadResult{}, fmt.Errorf("upload %s: the bucket has Object Lock and the upload names no lock date", path)
	}
	exists, err := s.exists(ctx, path)
	if err != nil {
		return UploadResult{}, fmt.Errorf("upload %s: check existing object: %s", path, err)
	}
	if exists {
		return UploadResult{}, fmt.Errorf("upload %s: object already exists; refusing to overwrite", path)
	}
	hr := &hashingReader{r: r, h: sha256.New()}
	var head bytes.Buffer
	n, err := io.CopyN(&head, hr, s3SinglePutMax+1)
	if err != nil && !errors.Is(err, io.EOF) {
		return UploadResult{}, fmt.Errorf("upload %s: %w", path, err)
	}
	opts := minio.PutObjectOptions{ContentType: contentType, UserTags: tags, PartSize: s.partSize}
	if contentType == "" {
		opts.ContentType = "application/octet-stream"
	}
	if locks {
		// AWS wants Content-MD5 (or a checksum) on writes with Object Lock
		// parameters; MD5 is the one every S3-compatible service takes.
		opts.Mode, opts.RetainUntilDate, opts.SendContentMd5 = minio.Compliance, until.UTC(), true
	}
	if n <= s3SinglePutMax {
		opts.SetMatchETagExcept("*")
		_, err = s.c.PutObject(ctx, s.bucket, path, bytes.NewReader(head.Bytes()), n, opts)
	} else {
		_, err = s.c.PutObject(ctx, s.bucket, path, io.MultiReader(&head, hr), -1, opts)
	}
	if err != nil {
		if r := minio.ToErrorResponse(err); r.StatusCode == http.StatusPreconditionFailed {
			return UploadResult{}, fmt.Errorf("upload %s: object already exists; refusing to overwrite", path)
		}
		msg := DescribeS3(err)
		if locks && minio.ToErrorResponse(err).StatusCode == http.StatusForbidden {
			msg += " (the bucket has Object Lock: an upload sets its retention, grant s3:PutObjectRetention)"
		}
		return UploadResult{}, fmt.Errorf("upload %s: %s", path, msg)
	}
	return UploadResult{Bytes: hr.n, SHA256: hex.EncodeToString(hr.h.Sum(nil))}, nil
}

// Locks implements Locker: whether the bucket has Object Lock enabled. The
// bucket's answer is kept for the life of s (Object Lock cannot be turned
// off on a bucket); an error reading it is kept only when it is
// ErrLockConfigDenied. A service without Object Lock answers no.
func (s *S3) Locks(ctx context.Context) (bool, error) {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	if s.lockKnown {
		return s.locks, s.lockErr
	}
	status, _, _, _, err := s.c.GetObjectLockConfig(ctx, s.bucket)
	if err != nil {
		r := minio.ToErrorResponse(err)
		switch {
		case r.Code == "ObjectLockConfigurationNotFoundError", r.Code == "NoSuchObjectLockConfiguration",
			r.Code == "NotImplemented", r.StatusCode == http.StatusNotImplemented, r.StatusCode == http.StatusMethodNotAllowed:
		case r.StatusCode == http.StatusForbidden || r.Code == "AccessDenied":
			s.lockErr = ErrLockConfigDenied
		default:
			return false, fmt.Errorf("read the bucket's Object Lock configuration: %s", DescribeS3(err))
		}
	}
	s.lockKnown, s.locks = true, err == nil && status == "Enabled"
	return s.locks, s.lockErr
}

// Retention returns an object's Object Lock mode and retain-until date; a
// zero date when it has none. It needs s3:GetObjectRetention.
func (s *S3) Retention(ctx context.Context, path string) (mode string, until time.Time, err error) {
	if err := validPath(path); err != nil {
		return "", time.Time{}, err
	}
	m, u, err := s.c.GetObjectRetention(ctx, s.bucket, path, "")
	if err != nil {
		if r := minio.ToErrorResponse(err); r.Code == "NoSuchObjectLockConfiguration" || r.Code == "ObjectLockConfigurationNotFoundError" {
			return "", time.Time{}, nil
		}
		return "", time.Time{}, errors.New(DescribeS3(err))
	}
	if m != nil {
		mode = m.String()
	}
	if u != nil {
		until = *u
	}
	return mode, until, nil
}

// ExtendLock implements Locker: it sets a compliance-mode retention until
// until on the object's current version, unless it is already locked at
// least that long. An object under a governance-mode retention keeps that
// mode: a lock long enough is left as it is, a shorter one is extended in
// governance mode. It never shortens a lock (the service would refuse that
// too), and does nothing for a date already past or where the bucket has no
// Object Lock. It needs s3:GetObjectRetention and s3:PutObjectRetention.
func (s *S3) ExtendLock(ctx context.Context, path string, until time.Time) error {
	if err := validPath(path); err != nil {
		return err
	}
	locks, err := s.Locks(ctx)
	if err != nil && !errors.Is(err, ErrLockConfigDenied) {
		return err
	}
	until = until.UTC().Truncate(time.Second)
	if !locks || !until.After(time.Now()) {
		return nil
	}
	mode, cur, err := s.Retention(ctx, path)
	if err != nil {
		return fmt.Errorf("read the lock of %s: %s", path, err)
	}
	m := minio.Compliance
	switch mode {
	case string(minio.Compliance):
	case string(minio.Governance):
		// An object Olympos did not lock itself, under a governance default
		// (security review v0.5 #21). Changing the mode needs
		// s3:BypassGovernanceRetention, which the server's credential does
		// not have, and without it the server cannot shorten or remove the
		// lock either: it is kept, and extended in governance mode.
		m = minio.Governance
	default:
		cur = time.Time{}
	}
	if !cur.Before(until) {
		return nil
	}
	if err := s.c.PutObjectRetention(ctx, s.bucket, path, minio.PutObjectRetentionOptions{Mode: &m, RetainUntilDate: &until}); err != nil {
		return fmt.Errorf("extend the lock of %s to %s: %s", path, until.Format(time.RFC3339), DescribeS3(err))
	}
	return nil
}

// Download reads at most max bytes of an object (probe/manifest use only).
func (s *S3) Download(ctx context.Context, path string, max int64) ([]byte, error) {
	if err := validPath(path); err != nil {
		return nil, err
	}
	o, err := s.c.GetObject(ctx, s.bucket, path, minio.GetObjectOptions{})
	if err != nil {
		return nil, errors.New(DescribeS3(err))
	}
	defer o.Close()
	b, err := io.ReadAll(io.LimitReader(o, max))
	if err != nil {
		return nil, errors.New(DescribeS3(err))
	}
	return b, nil
}

// SetTags replaces an object's tags.
func (s *S3) SetTags(ctx context.Context, path string, m map[string]string) error {
	if err := validPath(path); err != nil {
		return err
	}
	t, err := tags.NewTags(m, true)
	if err != nil {
		return err
	}
	if err := s.c.PutObjectTagging(ctx, s.bucket, path, t, minio.PutObjectTaggingOptions{}); err != nil {
		return errors.New(DescribeS3(err))
	}
	return nil
}

// GetTags reads an object's tags.
func (s *S3) GetTags(ctx context.Context, path string) (map[string]string, error) {
	if err := validPath(path); err != nil {
		return nil, err
	}
	t, err := s.c.GetObjectTagging(ctx, s.bucket, path, minio.GetObjectTaggingOptions{})
	if err != nil {
		return nil, errors.New(DescribeS3(err))
	}
	return t.ToMap(), nil
}

// ProbeDeleteRefused attempts to delete a probe object and reports whether
// the service refused it (AccessDenied, the healthy outcome). Only paths in
// ProbeDir are accepted: the server has no other delete code path.
func (s *S3) ProbeDeleteRefused(ctx context.Context, path string) (refused bool, err error) {
	if err := validPath(path); err != nil {
		return false, err
	}
	if !IsProbePath(path) {
		return false, fmt.Errorf("refusing to delete %q: only probe objects under %s/ may be touched", path, ProbeDir)
	}
	err = s.c.RemoveObject(ctx, s.bucket, path, minio.RemoveObjectOptions{})
	if err == nil {
		return false, nil
	}
	if r := minio.ToErrorResponse(err); r.StatusCode == http.StatusForbidden || r.Code == "AccessDenied" {
		return true, nil
	}
	return false, errors.New(DescribeS3(err))
}

var s3SigRe = regexp.MustCompile(`(?i)(X-Amz-(Signature|Credential|Security-Token)=)[^&\s"']+`)

// DescribeS3 turns an S3 client error into a short message (error code,
// HTTP status, message) without signatures or credentials.
func DescribeS3(err error) string {
	if err == nil {
		return ""
	}
	r := minio.ToErrorResponse(err)
	if r.StatusCode != 0 || r.Code != "" {
		code := r.Code
		if code == "" {
			code = http.StatusText(r.StatusCode)
		}
		msg := fmt.Sprintf("%s (HTTP %d)", code, r.StatusCode)
		if r.Message != "" && len(r.Message) < 300 {
			msg += ": " + r.Message
		}
		return secrets.RedactString(msg)
	}
	s := s3SigRe.ReplaceAllString(err.Error(), "$1"+secrets.Redacted)
	return secrets.RedactString(urlQueryRe.ReplaceAllString(s, "$1?"+secrets.Redacted))
}

// LoadS3Target reads an s3 destinations row and its secret key.
func LoadS3Target(ctx context.Context, q store.Querier, kv secrets.KeyVault, env *secrets.Envelope, id uuid.UUID) (S3Target, error) {
	var t S3Target
	var kind string
	var credID *uuid.UUID
	err := q.QueryRow(ctx, `SELECT kind, name, bucket, region, prefix, endpoint_override, path_style, access_key_id, secret_credential_id
		FROM destinations WHERE id = $1`, id).
		Scan(&kind, &t.Name, &t.Bucket, &t.Region, &t.Prefix, &t.EndpointOverride, &t.PathStyle, &t.AccessKeyID, &credID)
	if err != nil {
		return S3Target{}, fmt.Errorf("load destination: %w", store.NotFound(err))
	}
	if kind != KindS3 {
		return S3Target{}, fmt.Errorf("destination %q is of kind %s, not %s", t.Name, kind, KindS3)
	}
	if credID == nil {
		return S3Target{}, errors.New("destination has no secret key credential")
	}
	b, err := LoadSecret(ctx, q, kv, env, *credID, "S3 secret key")
	if err != nil {
		return S3Target{}, err
	}
	t.SecretKey = strings.TrimSpace(string(b))
	secrets.Zero(b)
	return t, nil
}

var _ Reader = (*S3)(nil)

// Open implements Reader: the size comes from StatObject, every ReadAt is
// one ranged GET pinned to the object's ETag. ctx bounds the returned
// Object's reads. A missing key is ErrObjectNotFound.
func (s *S3) Open(ctx context.Context, path string) (Object, error) {
	if err := validPath(path); err != nil {
		return nil, err
	}
	st, err := s.c.StatObject(ctx, s.bucket, path, minio.StatObjectOptions{})
	if err != nil {
		if minio.ToErrorResponse(err).Code == "NoSuchKey" { // 404 needs s3:ListBucket; without it, 403
			return nil, notFoundError{errors.New(DescribeS3(err))}
		}
		return nil, errors.New(DescribeS3(err))
	}
	return &rangeObject{ctx: ctx, size: st.Size, scrub: scrubS3, name: path, pinned: st.ETag != "",
		fetch: func(ctx context.Context, off, n int64) (io.ReadCloser, string, error) {
			opts := minio.GetObjectOptions{}
			if err := opts.SetRange(off, off+n-1); err != nil {
				return nil, "", err
			}
			if st.ETag != "" {
				// A replaced object fails with 412 instead of mixing bytes of
				// two versions.
				if err := opts.SetMatchETag(st.ETag); err != nil {
					return nil, "", err
				}
			}
			// Core's GetObject sends the request now; the client's own waits
			// for the first Read, where a request without an answer looks like
			// a body that broke off.
			body, _, h, err := minio.Core{Client: s.c}.GetObject(ctx, s.bucket, path, opts)
			return body, h.Get("Content-Range"), err
		}}, nil
}

// scrubS3 maps minio errors of a range read to readable ones.
func scrubS3(err error) error {
	if minio.ToErrorResponse(err).StatusCode == http.StatusPreconditionFailed {
		return &scrubbedError{msg: ErrObjectChanged.Error(), err: errors.Join(ErrObjectChanged, err)}
	}
	return &scrubbedError{msg: DescribeS3(err), err: err}
}
