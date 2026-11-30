// Package blob is the backup storage abstraction (Azure Blob, S3 and NFS
// destinations, see NewResolver). The server is the only
// writer; it never deletes (retention is storage lifecycle rules by tag, or
// snapshots / WORM for NFS).
package blob

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/google/uuid"
)

// UploadResult describes a finished upload.
type UploadResult struct {
	Bytes  int64
	SHA256 string // hex
}

// Writer uploads blobs to one destination.
type Writer interface {
	// Upload streams r to path (relative to the destination prefix is NOT
	// applied: callers pass the full path incl. prefix). tags become blob
	// index tags (e.g. olympos-tier=daily).
	Upload(ctx context.Context, path string, r io.Reader, contentType string, tags map[string]string) (UploadResult, error)
	// Prefix is the destination's configured prefix ("" allowed).
	Prefix() string
}

// ShortLock is how long an object outside the GFS tiers is locked where the
// destination locks objects (Locker): probes, test runs, audit raw reports,
// and a native run's objects until the run completes, when they are extended
// to their tier (#79).
const ShortLock = 24 * time.Hour

// Locker is a Writer that locks objects against delete and overwrite until a
// date (S3 Object Lock in compliance mode, #79). The server only ever extends
// a lock, never shortens it.
type Locker interface {
	// Locks reports whether the destination locks objects. When it does,
	// every upload names its date (UploadLocked) and Upload refuses.
	Locks(ctx context.Context) (bool, error)
	// UploadLocked is Upload with the object locked until until. Where the
	// destination does not lock objects it is Upload.
	UploadLocked(ctx context.Context, path string, r io.Reader, contentType string, tags map[string]string, until time.Time) (UploadResult, error)
	// ExtendLock locks path until until, unless it is locked at least that
	// long already. A no-op where the destination does not lock objects.
	ExtendLock(ctx context.Context, path string, until time.Time) error
}

// UploadUntil uploads r to path, locked until until where w locks objects
// (Locker); other writers ignore until.
func UploadUntil(ctx context.Context, w Writer, path string, r io.Reader, contentType string, tags map[string]string, until time.Time) (UploadResult, error) {
	if l, ok := w.(Locker); ok {
		return l.UploadLocked(ctx, path, r, contentType, tags, until)
	}
	return w.Upload(ctx, path, r, contentType, tags)
}

// ExtendLock extends the lock of path to until where w locks objects
// (Locker); a no-op on other writers.
func ExtendLock(ctx context.Context, w Writer, path string, until time.Time) error {
	if l, ok := w.(Locker); ok {
		return l.ExtendLock(ctx, path, until)
	}
	return nil
}

// Resolver opens a Writer for a destination row.
type Resolver interface {
	ForDestination(ctx context.Context, destinationID uuid.UUID) (Writer, error)
}

// LockDenied reports whether w locks objects where it can but cannot tell
// whether its bucket does (ErrLockConfigDenied): it then writes objects
// without a lock of Olympos's own, and runs say so (security review v0.5
// #11).
func LockDenied(ctx context.Context, w Writer) bool {
	l, ok := w.(Locker)
	if !ok {
		return false
	}
	_, err := l.Locks(ctx)
	return errors.Is(err, ErrLockConfigDenied)
}
