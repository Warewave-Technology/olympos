//go:build dev

package backup

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/ingest"
)

func TestLockUntil(t *testing.T) {
	from := time.Date(2026, 1, 31, 2, 0, 0, 0, time.UTC)
	ret := Retention{Daily: 7, Weekly: 4, Monthly: 12}
	for _, tc := range []struct {
		tier string
		ret  Retention
		want time.Time
	}{
		{"daily", ret, from.AddDate(0, 0, 7)},
		{"weekly", ret, from.AddDate(0, 0, 28)},
		{"monthly", ret, time.Date(2027, 1, 31, 2, 0, 0, 0, time.UTC)},
		{"monthly", Retention{Monthly: 1}, time.Date(2026, 3, 3, 2, 0, 0, 0, time.UTC)}, // calendar months, as AddDate
		{"test", ret, from.Add(blob.ShortLock)},
		{"daily", Retention{}, from.Add(blob.ShortLock)}, // never less than ShortLock
	} {
		got, err := lockUntil(tc.tier, tc.ret, from)
		if err != nil || !got.Equal(tc.want) {
			t.Errorf("lockUntil(%s, %+v) = %s, %v; want %s", tc.tier, tc.ret, got, err, tc.want)
		}
	}
	for _, tier := range []string{"", "audit", "yearly"} {
		if _, err := lockUntil(tier, ret, from); err == nil {
			t.Errorf("tier %q: no error", tier)
		}
	}
}

// lockMem is tagMem that locks objects (blob.Locker): it records each
// object's lock, raised by ExtendLock and never lowered, like S3 in
// compliance mode. failExtend fails every ExtendLock.
type lockMem struct {
	tagMem
	locks      map[string]time.Time
	failExtend error
}

func newLockMem() *lockMem {
	return &lockMem{tagMem: tagMem{newMemWriter()}, locks: map[string]time.Time{}}
}

func (m *lockMem) Locks(context.Context) (bool, error) { return true, nil }

func (m *lockMem) Upload(context.Context, string, io.Reader, string, map[string]string) (blob.UploadResult, error) {
	return blob.UploadResult{}, errors.New("no lock date")
}

func (m *lockMem) UploadLocked(ctx context.Context, path string, r io.Reader, ct string, tags map[string]string, until time.Time) (blob.UploadResult, error) {
	res, err := m.memWriter.Upload(ctx, path, r, ct, tags)
	if err == nil {
		m.mu.Lock()
		m.locks[path] = until
		m.mu.Unlock()
	}
	return res, err
}

func (m *lockMem) ExtendLock(_ context.Context, path string, until time.Time) error {
	if m.failExtend != nil {
		return m.failExtend
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if until.After(m.locks[path]) {
		m.locks[path] = until
	}
	return nil
}

func (m *lockMem) lock(path string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.locks[path]
}

// A native run's objects are locked for blob.ShortLock while they are
// incomplete; completion locks them for the copy's tier from the copy's
// start before tagging them complete (#79).
func TestNativeLocks(t *testing.T) {
	ctx := context.Background()
	m := newLockMem()
	from := time.Now().UTC().Add(-time.Hour)
	d := &nativeDest{ref: destRef{Name: "a"}, w: m, dir: "p/run", tier: "monthly", ret: DefaultRetention, from: from}
	s := newNativeSink(ctx, sinkRun, []*nativeDest{d})
	before := time.Now()
	if _, err := s.Put(ctx, sinkRun+"/data/x.bin", strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	s.close()
	if l := m.lock("p/run/data/x.bin"); l.Before(before.Add(blob.ShortLock)) || l.After(time.Now().Add(blob.ShortLock)) {
		t.Fatalf("incomplete object locked until %s, want about now + %s", l, blob.ShortLock)
	}
	objects := []ingest.ObjectRecord{{Key: sinkRun + "/data/x.bin"}}
	if err := retag(ctx, d, sinkRun, objects); err != nil {
		t.Fatal(err)
	}
	if l := m.lock("p/run/data/x.bin"); !l.Equal(from.AddDate(0, 12, 0)) {
		t.Fatalf("complete object locked until %s, want %s", l, from.AddDate(0, 12, 0))
	}
	if m.tags["p/run/data/x.bin"][StateTag] != StateComplete {
		t.Fatal("not tagged complete")
	}

	// An extend that fails leaves the object incomplete: the lifecycle rule
	// removes it once its short lock ends, and the copy fails.
	m2 := newLockMem()
	m2.failExtend = errors.New("AccessDenied (HTTP 403)")
	d2 := &nativeDest{ref: destRef{Name: "b"}, w: m2, dir: "p/run", tier: "daily", ret: DefaultRetention, from: from}
	s2 := newNativeSink(ctx, sinkRun, []*nativeDest{d2})
	if _, err := s2.Put(ctx, sinkRun+"/data/x.bin", strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	s2.close()
	if err := retag(ctx, d2, sinkRun, objects); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("retag with a failing extend: %v", err)
	}
	if m2.tags["p/run/data/x.bin"][StateTag] != StateIncomplete {
		t.Fatal("tagged complete without its lock")
	}

	// A run that may last longer than blob.ShortLock keeps its incomplete
	// objects locked until it can no longer complete (security review v0.5
	// #22).
	m3 := newLockMem()
	deadline := time.Now().UTC().Add(3 * 24 * time.Hour)
	d3 := &nativeDest{ref: destRef{Name: "c"}, w: m3, dir: "p/run", tier: "daily", ret: DefaultRetention, from: from, deadline: deadline}
	s3 := newNativeSink(ctx, sinkRun, []*nativeDest{d3})
	if _, err := s3.Put(ctx, sinkRun+"/data/x.bin", strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	s3.close()
	if l := m3.lock("p/run/data/x.bin"); !l.Equal(deadline) {
		t.Fatalf("incomplete object of a long run locked until %s, want its deadline %s", l, deadline)
	}
}

// retagChain extends the locks of the members it keeps: from each member's
// copy start, for the tier it is kept as.
func TestRetagChainLocks(t *testing.T) {
	const full, inc = "7c2e9d14-3b6a-4e8f-a1d5-9f0b4c7e2a61", "d41e7a90-5c2b-4b8e-9e3f-61a0c8b7d2f4"
	m := newLockMem()
	fullAt, incAt := time.Now().UTC().Add(-48*time.Hour), time.Now().UTC().Add(-24*time.Hour)
	for _, p := range []string{"p/" + full + "/.backup", "p/" + full + ".manifest.json", "p/" + inc + "/.backup", "p/" + inc + ".manifest.json"} {
		m.objs[p] = []byte("x")
	}
	m.locks["p/"+full+"/.backup"] = fullAt.AddDate(0, 0, 7)
	d := &nativeDest{ref: destRef{ID: uuid.New(), Name: "a"}, w: m}
	c := &nativeChain{Runs: []uuid.UUID{uuid.MustParse(full), uuid.MustParse(inc)}, dests: []*nativeDest{d},
		copies: []map[uuid.UUID]chainCopy{{d.ref.ID: {dir: "p/" + full, tier: "daily", started: fullAt}}, {d.ref.ID: {dir: "p/" + inc, tier: "weekly", started: incAt}}},
		manifests: []NativeChainManifest{{RunID: full, Objects: []ingest.ObjectRecord{{Key: full + "/.backup"}}},
			{RunID: inc, Objects: []ingest.ObjectRecord{{Key: inc + "/.backup"}}}}}
	ret := Retention{Daily: 7, Weekly: 5, Monthly: 12}
	now := time.Now().UTC()
	if err := retagChain(context.Background(), c, "daily", ret, now); err != nil {
		t.Fatal(err)
	}
	want := fullAt.AddDate(0, 0, 35)
	for _, p := range []string{"p/" + full + "/.backup", "p/" + full + ".manifest.json"} {
		if l := m.lock(p); !l.Equal(want) {
			t.Errorf("%s locked until %s, want %s", p, l, want)
		}
	}
	// The weekly member keeps its tags, and is locked for its own tier, or
	// as long as the new incremental when that is later (security review
	// v0.5 #10); here its own.
	for _, p := range []string{"p/" + inc + "/.backup", "p/" + inc + ".manifest.json"} {
		if l := m.lock(p); !l.Equal(incAt.AddDate(0, 0, 35)) {
			t.Errorf("weekly member %s locked until %s, want %s", p, l, incAt.AddDate(0, 0, 35))
		}
		if _, ok := m.tags[p]; ok {
			t.Errorf("weekly member %s re-tagged to %v", p, m.tags[p])
		}
	}
}

// Whatever the retention, every member of the chain, a weekly full
// included, is locked at least until the new incremental is (security
// review v0.5 #10): no member's lock ends while an incremental that needs
// it is still locked.
func TestRetagChainLocksOutlastIncremental(t *testing.T) {
	const full, inc = "7c2e9d14-3b6a-4e8f-a1d5-9f0b4c7e2a61", "d41e7a90-5c2b-4b8e-9e3f-61a0c8b7d2f4"
	for _, ret := range []Retention{{Daily: 30, Weekly: 4, Monthly: 12}, {Daily: 14, Weekly: 1, Monthly: 12}, {Daily: 7, Weekly: 0, Monthly: 12}} {
		m := newLockMem()
		fullAt := time.Date(2026, 11, 23, 2, 0, 0, 0, time.UTC) // a Monday
		incAt, now := fullAt.AddDate(0, 0, 1), fullAt.AddDate(0, 0, 6)
		d := &nativeDest{ref: destRef{ID: uuid.New(), Name: "a"}, w: m}
		c := &nativeChain{Runs: []uuid.UUID{uuid.MustParse(full), uuid.MustParse(inc)}, dests: []*nativeDest{d},
			copies: []map[uuid.UUID]chainCopy{{d.ref.ID: {dir: "p/" + full, tier: "weekly", started: fullAt}}, {d.ref.ID: {dir: "p/" + inc, tier: "daily", started: incAt}}},
			manifests: []NativeChainManifest{{RunID: full, Objects: []ingest.ObjectRecord{{Key: full + "/.backup"}}},
				{RunID: inc, Objects: []ingest.ObjectRecord{{Key: inc + "/.backup"}}}}}
		own, _ := lockUntil("weekly", ret, fullAt)
		for _, p := range []string{"p/" + full + "/.backup", "p/" + full + ".manifest.json"} {
			m.objs[p], m.locks[p] = []byte("x"), own
		}
		for _, p := range []string{"p/" + inc + "/.backup", "p/" + inc + ".manifest.json"} {
			m.objs[p] = []byte("x")
		}
		if err := retagChain(context.Background(), c, "daily", ret, now); err != nil {
			t.Fatal(err)
		}
		want, _ := lockUntil("daily", ret, now)
		for p := range m.objs {
			if l := m.lock(p); l.Before(want) {
				t.Errorf("%+v: %s locked until %s, before the incremental's %s", ret, p, l, want)
			}
		}
		if m.tags["p/"+inc+"/.backup"][TierTag] != "weekly" {
			t.Errorf("%+v: the daily member is tagged %v, want weekly", ret, m.tags["p/"+inc+"/.backup"])
		}
	}
}

// lockEngine writes a fixed body (streamCopies tests).
type lockEngine struct{}

func (lockEngine) Name() string        { return "test" }
func (lockEngine) Ext() string         { return "bin" }
func (lockEngine) ContentType() string { return "application/octet-stream" }
func (lockEngine) TestConnection(context.Context, EngineContext) (*ConnectionTest, error) {
	return nil, nil
}
func (lockEngine) Run(_ context.Context, _ EngineContext, w io.Writer) (*RunResult, error) {
	_, err := io.WriteString(w, "backup")
	return &RunResult{}, err
}

// streamCopies locks each copy, blob and manifest, for its destination's
// tier from the run's start.
func TestStreamCopiesLocks(t *testing.T) {
	a, b := newLockMem(), newLockMem()
	dests := []destRef{{ID: uuid.New(), Name: "a"}, {ID: uuid.New(), Name: "b"}}
	writers := map[uuid.UUID]blob.Writer{dests[0].ID: a, dests[1].ID: b}
	open := func(_ context.Context, id uuid.UUID) (blob.Writer, error) { return writers[id], nil }
	tiers := map[uuid.UUID]string{dests[0].ID: "daily", dests[1].ID: "monthly"}
	run := uuid.New()
	manifest := func(d destRef, mb ManifestBlob, tier string) Manifest { return Manifest{RunID: run, Tier: tier} }
	before := time.Now().UTC()
	_, copies, _, err := streamCopies(context.Background(), lockEngine{}, EngineContext{}, dests, open,
		func(prefix string) string { return prefix + "/r1.bin" }, tiers, DefaultRetention, manifest, func(s string) string { return s })
	after := time.Now().UTC()
	if err != nil || copies[0].Status != "succeeded" || copies[1].Status != "succeeded" {
		t.Fatalf("copies %+v, %v", copies, err)
	}
	for _, tc := range []struct {
		m   *lockMem
		add func(time.Time) time.Time
	}{
		{a, func(t time.Time) time.Time { return t.AddDate(0, 0, 7) }},
		{b, func(t time.Time) time.Time { return t.AddDate(0, 12, 0) }},
	} {
		for _, p := range []string{"p/r1.bin", ManifestPath("p/r1.bin", run)} {
			if l := tc.m.lock(p); l.Before(tc.add(before)) || l.After(tc.add(after)) {
				t.Errorf("%s locked until %s, want %s..%s", p, l, tc.add(before), tc.add(after))
			}
		}
	}
	// A tier without a lock fails the copy before anything is written.
	tiers[dests[0].ID] = "yearly"
	c := newLockMem()
	writers[dests[0].ID] = c
	_, copies, _, _ = streamCopies(context.Background(), lockEngine{}, EngineContext{}, dests[:1], open,
		func(prefix string) string { return prefix + "/r2.bin" }, tiers, DefaultRetention, manifest, func(s string) string { return s })
	if copies[0].Status != "failed" || !strings.Contains(copies[0].Err, "yearly") || len(c.objs) != 0 {
		t.Fatalf("unknown tier: %+v, stored %v", copies[0], c.objs)
	}
}
