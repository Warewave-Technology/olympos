package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Object is one stored blob opened for random reads: restores read a backup
// archive by ranges (the zip central directory first, then each entry)
// instead of downloading it. Size is fixed when the object is opened.
type Object interface {
	io.ReaderAt
	Size() int64
	Close() error
}

// Reader opens stored blobs for range reads. path is the full path including
// the destination prefix, the same as Writer.Upload takes.
type Reader interface {
	Open(ctx context.Context, path string) (Object, error)
}

// ReaderResolver opens a Reader for a destination row.
type ReaderResolver interface {
	ReaderFor(ctx context.Context, destinationID uuid.UUID) (Reader, error)
}

// ReaderFor implements ReaderResolver. It resolves the destination exactly
// like ForDestination; the Azure, S3 and NFS writers also read.
func (r *DestResolver) ReaderFor(ctx context.Context, destinationID uuid.UUID) (Reader, error) {
	w, err := r.ForDestination(ctx, destinationID)
	if err != nil {
		return nil, err
	}
	rd, ok := w.(Reader)
	if !ok {
		return nil, fmt.Errorf("destination %s does not support reads", destinationID)
	}
	return rd, nil
}

// sha256ChunkSize is the read size of SequentialSHA256.
const sha256ChunkSize = 8 << 20

// SequentialSHA256 hashes o in one front-to-back pass of 8 MiB reads and
// returns the hex digest. It stops with the context's error when ctx ends.
func SequentialSHA256(ctx context.Context, o Object) (string, error) {
	h := sha256.New()
	buf := make([]byte, sha256ChunkSize)
	size := o.Size()
	for off := int64(0); off < size; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		want := int64(len(buf))
		if rest := size - off; rest < want {
			want = rest
		}
		n, err := o.ReadAt(buf[:want], off)
		h.Write(buf[:n])
		off += int64(n)
		if err != nil && !(errors.Is(err, io.EOF) && int64(n) == want) {
			return "", fmt.Errorf("read at offset %d: %w", off, err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ErrObjectNotFound is returned by Reader.Open for an object that does not
// exist where its destination does: a deleted object, not storage that does
// not answer or a share that is not mounted. The error's message is the
// storage's own.
var ErrObjectNotFound = errors.New("the object does not exist")

// notFoundError marks a storage error as ErrObjectNotFound and keeps its
// message and its cause.
type notFoundError struct{ error }

func (e notFoundError) Is(target error) bool { return target == ErrObjectNotFound }
func (e notFoundError) Unwrap() error        { return e.error }

// ErrObjectChanged is returned when the blob was replaced between opening it
// and a later ranged read (the ETag no longer matches).
var ErrObjectChanged = errors.New("the backup object changed while it was being read")

// scrubbedError is an error whose message has been cleaned of credentials
// (SAS query strings, signatures) while the original stays reachable for
// errors.Is / errors.As (context.Canceled, ...).
type scrubbedError struct {
	msg string
	err error
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.err }

// rangeFetch returns a stream of exactly n bytes of the blob starting at off
// (n > 0, off+n <= size), and the answer's Content-Range. It sends the
// request: an error is the storage's answer, or that there was none after
// the storage client's own tries.
type rangeFetch func(ctx context.Context, off, n int64) (body io.ReadCloser, contentRange string, err error)

const (
	// readTries is how many answers one ReadAt reads. The storage clients try
	// a request again until its answer begins (that is theirs, and not done
	// here), and not a body that breaks off; a restore of a large backup reads
	// many thousands.
	readTries = 3
	// readRetryWait is the wait before the third try; the second is at once,
	// as ClickHouse gives up a read after half a second without a byte.
	readRetryWait = 250 * time.Millisecond
)

// rangeObject is an Object over a ranged-GET function: one request per
// ReadAt, never more than len(p) bytes, nothing buffered. When a body breaks
// off, the read of a pinned object goes on with a request for the rest.
type rangeObject struct {
	ctx   context.Context
	size  int64
	fetch rangeFetch
	// scrub turns a storage or transport error (from the request or from
	// reading the body) into one that is safe to show.
	scrub func(error) error
	// name is the object's path, for the log.
	name string
	// pinned reports that fetch asks for one version of the object (its
	// ETag). Without it the rest could be another version's.
	pinned bool
}

func (o *rangeObject) Size() int64  { return o.size }
func (o *rangeObject) Close() error { return nil }

func (o *rangeObject) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := o.ctx.Err(); err != nil {
		return 0, err
	}
	if off >= o.size {
		return 0, io.EOF
	}
	want := int64(len(p))
	if rest := o.size - off; rest < want {
		want = rest
	}
	n := 0
	for try := 1; ; try++ {
		m, again, err := o.read(p[n:want], off+int64(n))
		n += m
		if err == nil {
			break
		}
		again = again && o.pinned && try < readTries
		if again {
			o.wait(time.Duration(try-1) * readRetryWait)
		}
		if gone := o.ctx.Err(); gone != nil {
			return n, gone // the reader went away: that, not the storage, ended the read
		}
		if !again {
			return n, err
		}
		slog.Default().Info("storage: an answer broke off; asking for the rest", "object", o.name, "try", try, "read_bytes", n, "of_bytes", want, "err", err)
	}
	if int(want) < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// read fills p from off with one request. again reports that the body broke
// off, so that another request may give the rest.
func (o *rangeObject) read(p []byte, off int64) (n int, again bool, err error) {
	rc, got, err := o.fetch(o.ctx, off, int64(len(p)))
	if err != nil {
		return 0, false, o.scrub(err)
	}
	defer rc.Close()
	// A storage, or a proxy before it, that ignores Range sends the object
	// from its start.
	if (off > 0 || got != "") && !strings.HasPrefix(got, fmt.Sprintf("bytes %d-", off)) {
		return 0, false, errors.New("the storage did not answer with the part of the object that was asked for")
	}
	n, err = io.ReadFull(rc, p)
	switch {
	case err == nil:
		return n, false, nil
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return n, true, io.ErrUnexpectedEOF // the service sent fewer bytes than the range
	default:
		return n, true, o.scrub(err)
	}
}

// wait waits for d, or until the object's context ends.
func (o *rangeObject) wait(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-o.ctx.Done():
	case <-t.C:
	}
}

// fsObject is an Object over an open file.
type fsObject struct {
	ctx  context.Context
	f    *os.File
	size int64
}

func (o *fsObject) Size() int64  { return o.size }
func (o *fsObject) Close() error { return o.f.Close() }

func (o *fsObject) ReadAt(p []byte, off int64) (int, error) {
	if err := o.ctx.Err(); err != nil {
		return 0, err
	}
	return o.f.ReadAt(p, off)
}
