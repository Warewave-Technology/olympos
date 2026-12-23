//go:build dev

package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"sync"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/ingest"
)

const resumeRun = "3c1d5e2f-0a4b-4c6d-8e9f-0a1b2c3d4e5f"

// countingReader is a memReader that records the size of every read.
type countingReader struct {
	memReader
	mu    sync.Mutex
	reads []int
}

type countingObject struct {
	blob.Object
	c *countingReader
}

func (c *countingReader) Open(ctx context.Context, path string) (blob.Object, error) {
	o, err := c.memReader.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	return countingObject{o, c}, nil
}

func (o countingObject) ReadAt(p []byte, off int64) (int, error) {
	o.c.mu.Lock()
	o.c.reads = append(o.c.reads, len(p))
	o.c.mu.Unlock()
	return o.Object.ReadAt(p, off)
}

// resumeFixture is both sources that serve verified manifests, over one
// signed object whose stored bytes a test may change.
type resumeFixture struct {
	key  string
	body []byte
	r    *countingReader
	src  ingest.ResumeSource
}

func (f *resumeFixture) store(b []byte) {
	f.r.memWriter.mu.Lock()
	defer f.r.memWriter.mu.Unlock()
	f.r.objs["p/"+resumeRun+"/data/x.bin"] = b
}

// altered is the object with one byte of block b changed.
func (f *resumeFixture) altered(b int) []byte {
	out := bytes.Clone(f.body)
	out[b*nativeBlock+7] ^= 1
	return out
}

func eachResumeSource(t *testing.T, size int, test func(t *testing.T, f *resumeFixture)) {
	t.Helper()
	body := make([]byte, size)
	rng := rand.NewChaCha8([32]byte{1})
	_, _ = rng.Read(body)
	sum := sha256.Sum256(body)
	key := resumeRun + "/data/x.bin"
	ms := []NativeChainManifest{{RunID: resumeRun, Objects: []ingest.ObjectRecord{{Key: key, Size: int64(size), SHA256: hex.EncodeToString(sum[:])}}}}
	log := slog.New(slog.DiscardHandler)
	for name, mk := range map[string]func(blob.Reader) (ingest.Source, error){
		"chain": func(r blob.Reader) (ingest.Source, error) {
			return newChainSourceOn(r, []string{"p/" + resumeRun}, ms, log)
		},
		"restore": func(r blob.Reader) (ingest.Source, error) {
			return NewNativeRestoreSource(r, ms, []string{"p/" + resumeRun}, map[string]bool{key: true}, log)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &resumeFixture{key: key, body: body, r: &countingReader{memReader: memReader{&memWriter{objs: map[string][]byte{}}}}}
			f.store(body)
			s, err := mk(f.r)
			if err != nil {
				t.Fatal(err)
			}
			rs, ok := s.(ingest.ResumeSource)
			if !ok {
				t.Fatalf("%T does not go on with a broken read", s)
			}
			f.src = rs
			test(t, f)
		})
	}
}

// readN reads n bytes of the object from its start, as a client whose
// connection then breaks.
func (f *resumeFixture) readN(t *testing.T, n int) {
	t.Helper()
	rc, _, err := f.src.Open(context.Background(), f.key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	got := make([]byte, n)
	if _, err := io.ReadFull(rc, got); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
}

// from reads the object from start to its end.
func (f *resumeFixture) from(t *testing.T, start int) ([]byte, error) {
	t.Helper()
	rc, rec, err := f.src.OpenAt(context.Background(), f.key, int64(start))
	if err != nil {
		t.Fatalf("OpenAt(%d): %v", start, err)
	}
	defer func() { _ = rc.Close() }()
	if rec.Size != int64(len(f.body)) || rec.Key != f.key {
		t.Fatalf("OpenAt(%d): %+v", start, rec)
	}
	return io.ReadAll(rc)
}

// A broken read goes on from any offset of what was given before, more than
// once, and the rest is the object's.
func TestSourcesResume(t *testing.T) {
	for _, size := range []int{4*nativeBlock + 1234, 4 * nativeBlock} {
		eachResumeSource(t, size, func(t *testing.T, f *resumeFixture) {
			f.readN(t, 2*nativeBlock)
			for _, start := range []int{0, 1, nativeBlock, nativeBlock + 99, 2 * nativeBlock} {
				got, err := f.from(t, start)
				if err != nil || !bytes.Equal(got, f.body[start:]) {
					t.Fatalf("size %d, from %d: %d bytes, %v", size, start, len(got), err)
				}
			}
		})
	}
}

// A read that did not get that far, or at all, is not gone on with.
func TestSourcesResumeRefusesWhatWasNotGiven(t *testing.T) {
	eachResumeSource(t, 4*nativeBlock, func(t *testing.T, f *resumeFixture) {
		refused := func(start int64) {
			t.Helper()
			if rc, _, err := f.src.OpenAt(context.Background(), f.key, start); !errors.Is(err, ingest.ErrNotResumable) {
				t.Errorf("OpenAt(%d): %v, %v, want ErrNotResumable", start, rc, err)
			}
		}
		refused(1)
		refused(nativeBlock)
		f.readN(t, nativeBlock)
		refused(nativeBlock + 1)
		refused(3 * nativeBlock)
		refused(4 * nativeBlock)
		refused(-1)
	})
}

// The bytes a client kept from a broken read count: an object that was
// altered only while it was read the first time never reaches it whole,
// though what is stored now is the signed object.
func TestSourcesResumeBindsTheFirstRead(t *testing.T) {
	eachResumeSource(t, 4*nativeBlock+10, func(t *testing.T, f *resumeFixture) {
		f.store(f.altered(0))
		f.readN(t, 2*nativeBlock)
		f.store(f.body)
		got, err := f.from(t, 2*nativeBlock)
		if !errors.Is(err, errChainObject) || len(got) > 2*nativeBlock {
			t.Fatalf("%d bytes, %v", len(got), err)
		}
		if rs, ok := any(f.src).(interface{ Failed() string }); ok && rs.Failed() != f.key {
			t.Errorf("Failed() = %q", rs.Failed())
		}
	})
}

// A read from the start does not begin a new version of the object: the
// altered bytes of the first read still cannot be joined to the good rest.
func TestSourcesResumeAfterAFreshRead(t *testing.T) {
	eachResumeSource(t, 4*nativeBlock+10, func(t *testing.T, f *resumeFixture) {
		f.store(f.altered(0))
		f.readN(t, 2*nativeBlock)
		f.store(f.body)
		if got, err := f.from(t, 0); !errors.Is(err, errChainObject) || len(got) != 0 {
			t.Fatalf("from the start: %d bytes, %v", len(got), err)
		}
		if got, err := f.from(t, 2*nativeBlock); !errors.Is(err, errChainObject) || len(got) > 2*nativeBlock {
			t.Fatalf("the rest: %d bytes, %v", len(got), err)
		}
	})
}

// An altered object is not given to its end by any read of it, not only by
// the first one that got there.
func TestSourcesFailEveryReadOfAnAlteredObject(t *testing.T) {
	eachResumeSource(t, 4*nativeBlock+10, func(t *testing.T, f *resumeFixture) {
		f.store(f.altered(4))
		for i := range 3 {
			if got, err := f.from(t, 0); !errors.Is(err, errChainObject) || len(got) != 4*nativeBlock {
				t.Fatalf("read %d: %d bytes, %v", i, len(got), err)
			}
		}
	})
}

// An object altered after the break: nothing of a block that differs from
// the one given before is given, and an altered later block fails the read
// before its last bytes.
func TestSourcesResumeChecksTheSecondRead(t *testing.T) {
	eachResumeSource(t, 4*nativeBlock+10, func(t *testing.T, f *resumeFixture) {
		f.readN(t, 2*nativeBlock)
		f.store(f.altered(1))
		if got, err := f.from(t, nativeBlock+100); !errors.Is(err, errChainObject) || len(got) != 0 {
			t.Fatalf("a block given before: %d bytes, %v", len(got), err)
		}
	})
	eachResumeSource(t, 4*nativeBlock+10, func(t *testing.T, f *resumeFixture) {
		f.readN(t, 2*nativeBlock)
		f.store(f.altered(3))
		if got, err := f.from(t, nativeBlock); !errors.Is(err, errChainObject) || len(got) != 3*nativeBlock {
			t.Fatalf("a later block: %d bytes, %v", len(got), err)
		}
	})
}

// An object of one block is checked before any of it is given.
func TestSourcesCheckASmallObjectFirst(t *testing.T) {
	eachResumeSource(t, 5000, func(t *testing.T, f *resumeFixture) {
		if got, err := f.from(t, 100); err != nil || !bytes.Equal(got, f.body[100:]) {
			t.Fatalf("%d bytes, %v", len(got), err)
		}
		f.store(f.altered(0))
		for _, start := range []int{0, 100} {
			if got, err := f.from(t, start); !errors.Is(err, errChainObject) || len(got) != 0 {
				t.Fatalf("altered, from %d: %d bytes, %v", start, len(got), err)
			}
		}
	})
}

// ClickHouse reads one object through several connections at once when
// tables share a file: each reader gets all of it.
func TestSourcesReadersAtOnce(t *testing.T) {
	eachResumeSource(t, 6*nativeBlock+3, func(t *testing.T, f *resumeFixture) {
		errs := make(chan error, 8)
		for range cap(errs) {
			go func() {
				rc, _, err := f.src.Open(context.Background(), f.key)
				if err != nil {
					errs <- err
					return
				}
				defer func() { _ = rc.Close() }()
				got, err := io.ReadAll(rc)
				if err == nil && !bytes.Equal(got, f.body) {
					err = fmt.Errorf("%d bytes that are not the object's", len(got))
				}
				errs <- err
			}()
		}
		for range cap(errs) {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
	})
}

// The destination is asked for whole blocks, however small the reads are:
// one request each, not one per 32 KiB the endpoint sends.
func TestSourcesReadBlocks(t *testing.T) {
	eachResumeSource(t, 3*nativeBlock+5, func(t *testing.T, f *resumeFixture) {
		rc, _, err := f.src.Open(context.Background(), f.key)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rc.Close() }()
		if n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{rc}, make([]byte, 32<<10)); err != nil || n != int64(len(f.body)) {
			t.Fatalf("%d bytes, %v", n, err)
		}
		if want := []int{nativeBlock, nativeBlock, nativeBlock, 5}; fmt.Sprint(f.r.reads) != fmt.Sprint(want) {
			t.Fatalf("reads of %v bytes, want %v", f.r.reads, want)
		}
	})
}
