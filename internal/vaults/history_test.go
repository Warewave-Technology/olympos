package vaults

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestWriterName(t *testing.T) {
	for _, tc := range []struct{ display, upn, subject, want string }{
		{"Mia Maker", "mia@contoso.com", "sub-1", "Mia Maker"},
		{"", "mia@contoso.com", "sub-1", "mia@contoso.com"},
		{"  ", "", "sub-1", "sub-1"},
		{"", "", "", ""},
	} {
		if got := writerName(tc.display, tc.upn, tc.subject); got != tc.want {
			t.Fatalf("writerName(%q, %q, %q) = %q, want %q", tc.display, tc.upn, tc.subject, got, tc.want)
		}
	}
}

func TestVersionState(t *testing.T) {
	for _, tc := range []struct {
		v    VersionInfo
		want string
	}{
		{VersionInfo{Version: 1}, VersionKept},
		{VersionInfo{Version: 2, DeletionTime: "2026-12-11T09:00:00Z"}, VersionSoftDeleted},
		{VersionInfo{Version: 3, DeletionTime: "2026-12-11T09:00:00Z", Destroyed: true}, VersionDestroyed},
	} {
		if got := versionState(tc.v); got != tc.want {
			t.Fatalf("versionState(%+v) = %q, want %q", tc.v, got, tc.want)
		}
	}
}

func TestKeyInfoSource(t *testing.T) {
	// Never changed since the baseline: every key came with it.
	if ki := keyInfo([]string{"a"}, 1, 1, nil, nil); ki[0].Source != KeySourceImported || ki[0].Version != nil {
		t.Fatalf("at baseline: %+v", ki)
	}
	// One version above the baseline, written outside Olympos.
	if ki := keyInfo([]string{"a"}, 2, 1, nil, nil); ki[0].Source != KeySourceUnknown {
		t.Fatalf("outside write: %+v", ki)
	}
	// Written by Olympos; changed_at falls back to applied_at without Vault metadata.
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	cr := uuid.New()
	writes := map[int]managedWrite{2: {Writer: Writer{Kind: WriterOlympos, RequestID: &cr}, AppliedAt: &at,
		Changes: []KeyChange{{Op: "replace", Key: "a"}}}}
	ki := keyInfo([]string{"a", "b"}, 2, 1, nil, writes)
	if ki[0].Source != KeySourceOlympos || *ki[0].Version != 2 || *ki[0].RequestID != cr || !ki[0].ChangedAt.Equal(at) {
		t.Fatalf("olympos key: %+v", ki[0])
	}
	if ki[1].Source != KeySourceImported || ki[1].ChangedAt != nil {
		t.Fatalf("untouched key: %+v", ki[1])
	}
}

// TestKeyInfoIgnoresVersionsAboveCurrent: a managed version above
// current_version (the index lags an approval) changes no key: a key it
// replaced keeps its earlier version, a key it deleted keeps its source.
func TestKeyInfoIgnoresVersionsAboveCurrent(t *testing.T) {
	r7, r8 := uuid.New(), uuid.New()
	writes := map[int]managedWrite{
		7: {Writer: Writer{Kind: WriterOlympos, RequestID: &r7}, Changes: []KeyChange{{Op: "create", Key: "a"}, {Op: "create", Key: "b"}}},
		8: {Writer: Writer{Kind: WriterOlympos, RequestID: &r8}, Changes: []KeyChange{{Op: "replace", Key: "a"}, {Op: "delete", Key: "b"}}},
	}
	ki := keyInfo([]string{"a", "b"}, 7, 6, nil, writes)
	for i, k := range []string{"a", "b"} {
		if ki[i].Key != k || ki[i].Source != KeySourceOlympos || ki[i].Version == nil || *ki[i].Version != 7 || *ki[i].RequestID != r7 {
			t.Fatalf("%s: %+v", k, ki[i])
		}
	}
}

// TestSecretVersionsUnknownChanges: a managed version whose request has no
// key items left says keys_changed unknown (nil), not an empty list.
func TestSecretVersionsUnknownChanges(t *testing.T) {
	cr := uuid.New()
	writes := map[int]managedWrite{2: {Writer: Writer{Kind: WriterOlympos, RequestID: &cr}}}
	sv := secretVersions([]VersionInfo{{Version: 1}, {Version: 2}}, 1, writes)
	if !sv[1].ByOlympos || sv[1].KeysChanged != nil {
		t.Fatalf("v2: %+v", sv[1])
	}
}
