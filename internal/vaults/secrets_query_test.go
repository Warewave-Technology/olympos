package vaults_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/vaults"
)

func TestParseSecretsQuery(t *testing.T) {
	utc := func(y int, m time.Month, d, h, min int) time.Time {
		return time.Date(y, m, d, h, min, 0, 0, time.UTC)
	}

	tests := []struct {
		name    string
		query   string
		wantErr string // key of the expected field error; empty means valid
		check   func(t *testing.T, q vaults.SecretsQuery)
	}{
		{
			name:  "empty values give the defaults",
			query: "",
			check: func(t *testing.T, q vaults.SecretsQuery) {
				if q.Sort != "changed" || q.Order != "desc" || q.Page != 1 || q.PerPage != 25 {
					t.Fatalf("defaults = sort %q order %q page %d per_page %d", q.Sort, q.Order, q.Page, q.PerPage)
				}
				if q.ChangedBefore != nil || q.ChangedAfter != nil {
					t.Fatalf("time bounds set without parameters: %v %v", q.ChangedBefore, q.ChangedAfter)
				}
			},
		},
		{name: "per_page 30 is rejected", query: "per_page=30", wantErr: "per_page"},
		{name: "per_page 50 is accepted", query: "per_page=50", check: func(t *testing.T, q vaults.SecretsQuery) {
			if q.PerPage != 50 {
				t.Fatalf("PerPage = %d, want 50", q.PerPage)
			}
		}},
		{name: "sort name is rejected", query: "sort=name", wantErr: "sort"},
		{name: "status old is rejected", query: "status=old", wantErr: "status"},
		{name: "status drift is accepted", query: "status=drift", check: func(t *testing.T, q vaults.SecretsQuery) {
			if q.Status != "drift" {
				t.Fatalf("Status = %q, want drift", q.Status)
			}
		}},
		{name: "page 0 is rejected", query: "page=0", wantErr: "page"},
		{name: "page above 100000 is rejected", query: "page=100001", wantErr: "page"},
		{name: "page 100000 is accepted", query: "page=100000", check: func(t *testing.T, q vaults.SecretsQuery) {
			if q.Page != 100000 {
				t.Fatalf("Page = %d, want 100000", q.Page)
			}
		}},
		{name: "changed_after date is UTC midnight", query: "changed_after=2026-12-01", check: func(t *testing.T, q vaults.SecretsQuery) {
			if q.ChangedAfter == nil || !q.ChangedAfter.Equal(utc(2026, time.December, 1, 0, 0)) {
				t.Fatalf("ChangedAfter = %v, want 2026-12-01T00:00:00Z", q.ChangedAfter)
			}
		}},
		{name: "changed_before RFC 3339 is parsed", query: "changed_before=2026-12-01T10:00:00Z", check: func(t *testing.T, q vaults.SecretsQuery) {
			if q.ChangedBefore == nil || !q.ChangedBefore.Equal(utc(2026, time.December, 1, 10, 0)) {
				t.Fatalf("ChangedBefore = %v, want 2026-12-01T10:00:00Z", q.ChangedBefore)
			}
		}},
		{name: "changed_before with an offset is converted to UTC", query: "changed_before=2026-12-01T12:00:00%2B02:00", check: func(t *testing.T, q vaults.SecretsQuery) {
			if q.ChangedBefore == nil || !q.ChangedBefore.Equal(utc(2026, time.December, 1, 10, 0)) || q.ChangedBefore.Location() != time.UTC {
				t.Fatalf("ChangedBefore = %v, want 2026-12-01T10:00:00Z in UTC", q.ChangedBefore)
			}
		}},
		{name: "changed_before word is rejected", query: "changed_before=yesterday", wantErr: "changed_before"},
		{name: "folder is normalized", query: "folder=/shop", check: func(t *testing.T, q vaults.SecretsQuery) {
			if q.Folder != "shop/" {
				t.Fatalf("Folder = %q, want shop/", q.Folder)
			}
		}},
		{name: "mount is normalized", query: "mount=secret", check: func(t *testing.T, q vaults.SecretsQuery) {
			if q.Mount != "secret/" {
				t.Fatalf("Mount = %q, want secret/", q.Mount)
			}
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := url.ParseQuery(tc.query)
			if err != nil {
				t.Fatalf("ParseQuery(%q): %v", tc.query, err)
			}
			q, errs := vaults.ParseSecretsQuery(v)
			if tc.wantErr != "" {
				if _, ok := errs[tc.wantErr]; !ok {
					t.Fatalf("errs = %v, want a field error for %q", errs, tc.wantErr)
				}
				return
			}
			if len(errs) != 0 {
				t.Fatalf("unexpected field errors: %v", errs)
			}
			if tc.check != nil {
				tc.check(t, q)
			}
		})
	}
}
