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
